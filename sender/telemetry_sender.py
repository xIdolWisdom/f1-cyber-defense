import os, time, json, ssl, asyncio, hmac, hashlib, random
from dotenv import load_dotenv

load_dotenv()
HOST = os.getenv("GATEWAY_HOST","127.0.0.1")
PORT = int(os.getenv("GATEWAY_PORT","8443"))
HMAC_SECRET = os.getenv("HMAC_SECRET","changeme").encode()

def hmac_hex(payload: bytes) -> str:
    return hmac.new(HMAC_SECRET, payload, hashlib.sha256).hexdigest()

def sample():
    speed = max(0.0, min(330.0, random.gauss(220, 30)))
    throttle = max(0.0, min(1.0, random.random()))
    brake = 0.0 if throttle > 0.6 else random.random()*0.6
    gear = random.choice([1,2,3,4,5,6,7,8])
    lat, lon = 26.377, -80.101
    return {
        "speed_kph": round(speed, 2),
        "throttle": round(throttle, 2),
        "brake": round(brake, 2),
        "gear": gear,
        "lat": lat,
        "lon": lon
    }

def canonical_pack(data, ts):
    return json.dumps({"data":data,"ts":ts}, separators=(",",":"), sort_keys=True).encode()

def client_ssl():
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

async def run():
    reader, writer = await asyncio.open_connection(HOST, PORT, ssl=client_ssl())
    print("Connected to gateway.")
    try:
        for _ in range(300):
            data = sample()
            ts = time.time()
            payload = canonical_pack(data, ts)
            sig = hmac_hex(payload)
            msg = {"data": data, "ts": ts, "hmac": sig}
            writer.write((json.dumps(msg)+"\n").encode())
            await writer.drain()
            ack = await reader.readline()
            if ack:
                print("Gateway:", ack.decode().strip())
            await asyncio.sleep(0.1)
    finally:
        writer.close()
        await writer.wait_closed()

if __name__ == "__main__":
    asyncio.run(run())
