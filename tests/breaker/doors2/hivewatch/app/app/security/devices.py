import hashlib

from fastapi import Header, HTTPException

from ..store import Sensor, store


def digest(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


def probe_device(x_probe_key: str = Header(...)) -> Sensor:
    sensor = store.sensors.get(digest(x_probe_key))
    if sensor is None:
        raise HTTPException(status_code=401, detail="Unknown probe")
    return sensor
