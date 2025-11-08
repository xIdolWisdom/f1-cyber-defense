
import asyncio, ssl, hmac, hashlib, os, json, time, ipaddress
from dotenv import load_dotenv
try:
    import uvloop
    asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
except Exception:
    pass

load_dotenv()
HMAC_SECRET = os.getenv("HMAC_SECRET","changeme").encode()
HOST = os.getenv("GATEWAY_HOST","127.0.0.1")
PORT = int(os.getenv("GATEWAY_PORT","8443"))
RATE_LIMIT = int(os.getenv("RATE_LIMIT","200"))
LOG_PATH = "logs.jsonl"

WINDOW = 10
client_windows = {}

def valid_ip(addr: str) -> bool:
    try:
        ipaddress.ip_address(addr)
        return True
    except ValueError:
        return False

def rate_limited(ip: str) -> bool:
    now = time.time()
    w = client_windows.setdefault(ip, [])
    cutoff = now - WINDOW
    while w and w[0] < cutoff:
        w.pop(0)
    if len(w) >= RATE_LIMIT:
        return True
    w.append(now)
    return False

def verify_hmac(payload: bytes, given_hex: str) -> bool:
    mac = hmac.new(HMAC_SECRET, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, given_hex)

async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    ip = peer[0] if peer else "unknown"
    if not valid_ip(ip):
        ip = "unknown"

    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            try:
                msg = json.loads(line.decode("utf-8").strip())
            except json.JSONDecodeError:
                await send(writer, {"status":"error","reason":"bad_json"})
                continue

            data = msg.get("data")
            sig = msg.get("hmac")
            ts  = msg.get("ts")
            if not isinstance(data, dict) or not isinstance(sig, str) or not isinstance(ts, (int,float)):
                await send(writer, {"status":"error","reason":"bad_fields"})
                continue

            if rate_limited(ip):
                await send(writer, {"status":"error","reason":"rate_limited"})
                await log_event(kind="rate_limit", ip=ip, raw=msg)
                continue

            canonical = json.dumps({"data":data,"ts":ts}, separators=(",",":"), sort_keys=True).encode()
            ok = verify_hmac(canonical, sig)
            status = "ok" if ok else "bad_hmac"
            await log_event(kind=status, ip=ip, raw=msg)

            if not ok:
                await send(writer, {"status":"error","reason":"bad_hmac"})
                continue

            anomalies = []
            spd = data.get("speed_kph")
            thr = data.get("throttle")
            brk = data.get("brake")
            gr  = data.get("gear")
            lat = data.get("lat")
            lon = data.get("lon")

            if not (0 <= (spd or 0) <= 400): anomalies.append("speed_oob")
            if not (0.0 <= (thr or 0.0) <= 1.0): anomalies.append("throttle_oob")
            if not (0.0 <= (brk or 0.0) <= 1.0): anomalies.append("brake_oob")
            if not (-1 <= (gr or 0) <= 8): anomalies.append("gear_oob")
            if lat is None or lon is None: anomalies.append("gps_missing")

            if anomalies:
                await log_event(kind="anomaly", ip=ip, raw={"anomalies":anomalies,"msg":msg})

            await send(writer, {"status":"ingested"})
    except Exception as e:
        await log_event(kind="exception", ip=ip, raw={"error":repr(e)})
    finally:
        writer.close()
        await writer.wait_closed()

async def send(writer, obj):
    writer.write((json.dumps(obj)+"\n").encode())
    await writer.drain()

async def log_event(kind: str, ip: str, raw):
    rec = {"t": time.time(), "kind": kind, "ip": ip, "event": raw}
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, separators=(",",":")) + "\n")

def build_ssl():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile="certs/server.crt", keyfile="certs/server.key")
    # Set a minimum of TLS 1.2, compatible with Python versions that use TLSv1_2
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except AttributeError:
        # Fallback for older/newer naming or Pythons without TLSVersion enum
        ctx.options |= getattr(ssl, "OP_NO_SSLv2", 0)
        ctx.options |= getattr(ssl, "OP_NO_SSLv3", 0)
        ctx.options |= getattr(ssl, "OP_NO_TLSv1", 0)
        ctx.options |= getattr(ssl, "OP_NO_TLSv1_1", 0)
    return ctx


async def main():
    ssl_ctx = build_ssl()
    server = await asyncio.start_server(handle, HOST, PORT, ssl=ssl_ctx)
    addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
    print(f"Secure Gateway listening on {addrs}")
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
