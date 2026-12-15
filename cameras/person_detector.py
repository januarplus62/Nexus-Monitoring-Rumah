"""Person detection on camera pictures (video wall tiles and live view).

Model: YOLOX-tiny (Megvii, Apache-2.0, COCO class 0 "person"), ONNX, run by OpenCV DNN on the CPU at 416x416
(about 160 ms and 160 ms of CPU per picture on the i3-4170 server with one thread). Inference runs in one worker thread with a capped number of
OpenCV threads, so several cameras never take every core.

Rules that keep the overlay honest:
- a confident detection (score >= STRONG) is shown as a person;
- a weak detection (MIN_SCORE..STRONG) is shown only if something moved inside its box since the previous picture
  of the same camera: this drops static look-alikes (a black bag, a chair) that the model scores ~0.4;
- every box carries `moving` (pixels changed inside the box), which the UI shows as the movement sensor.

Infrared: a camera in night (IR) mode sends a picture without colour. `infrared` is true when the mean chroma of the
picture is below IR_CHROMA, and the UI switches the overlay colour so it stays visible on a grey picture.

If OpenCV/numpy or the model file is missing, `available()` is false with a reason; nothing pretends to detect.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

log = logging.getLogger("nexus.detect")

MODEL_FILE = Path(__file__).resolve().parent.parent / "models" / "yolox_tiny.onnx"
MODEL_SHA256 = "427cc366d34e27ff7a03e2899b5e3671425c262ea2291f88bb942bc1cc70b0f7"
MODEL_URL = "https://github.com/Megvii-BaseDetection/YOLOX/releases/download/0.1.1rc0/yolox_tiny.onnx"
INPUT = 416
MIN_SCORE = 0.35
STRONG = 0.50
NMS_IOU = 0.45
IR_CHROMA = 2.0            # mean |Cr-128|,|Cb-128| below this = picture without colour (night/IR mode)
MOTION_DELTA = 18          # grey-level change that counts as a moved pixel
MOTION_FRACTION = 0.02     # share of moved pixels inside a box for it to count as moving
MOTION_W, MOTION_H = 160, 90


class DetectorUnavailable(RuntimeError):
    pass


class PersonDetector:
    def __init__(self, model_path: Path = MODEL_FILE, threads: int = 1, verify: bool = True) -> None:
        self.model_path = Path(model_path)
        self.threads = threads
        self.verify = verify
        self._net = None
        self._grid = None
        self._cv2 = self._np = None
        self._error: str | None = None
        self._loaded = False
        self._lock = threading.Lock()
        self._prev: dict[Any, Any] = {}               # key -> previous small grey picture (motion)
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="detect")
        self.stats = {"runs": 0, "total_ms": 0.0, "last_ms": None}

    # ------------------------------------------------------------ setup
    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        try:
            import cv2
            import numpy as np
        except ImportError as exc:
            self._error = f"OpenCV/numpy not installed ({exc.name}); pip install -r requirements.txt"
            return
        if not self.model_path.is_file():
            self._error = f"model file missing: {self.model_path} (python -m cameras.person_detector --download)"
            return
        if self.verify:
            digest = hashlib.sha256(self.model_path.read_bytes()).hexdigest()
            if digest != MODEL_SHA256:
                self._error = "model file checksum mismatch (corrupt or replaced); download it again"
                return
        try:
            cv2.setNumThreads(self.threads)
            self._net = cv2.dnn.readNetFromONNX(str(self.model_path))
        except Exception as exc:                          # noqa: BLE001 - reported as unavailable
            self._error = f"model could not be loaded: {type(exc).__name__}: {exc}"[:300]
            return
        self._cv2, self._np = cv2, np
        grids, strides = [], []
        for s in (8, 16, 32):
            n = INPUT // s
            yv, xv = np.meshgrid(np.arange(n), np.arange(n), indexing="ij")
            grids.append(np.stack((xv, yv), 2).reshape(-1, 2))
            strides.append(np.full((n * n, 1), s))
        self._grid = (np.concatenate(grids).astype(np.float32), np.concatenate(strides).astype(np.float32))
        log.info("person detector ready (%s, %d threads)", self.model_path.name, self.threads)

    def available(self) -> tuple[bool, str | None]:
        with self._lock:
            self._load()
        return self._net is not None, self._error

    # ------------------------------------------------------------ work
    async def analyze(self, jpeg: bytes, key: Any) -> dict[str, Any]:
        """Persons in a JPEG. `key` identifies the camera/stream for the motion comparison."""
        ok, err = self.available()
        if not ok:
            raise DetectorUnavailable(err or "detector unavailable")
        return await asyncio.get_running_loop().run_in_executor(self._pool, self._analyze, jpeg, key)

    def forget(self, key: Any) -> None:
        self._prev.pop(key, None)

    def _analyze(self, jpeg: bytes, key: Any) -> dict[str, Any]:
        cv2, np = self._cv2, self._np
        t0 = time.perf_counter()
        img = cv2.imdecode(np.frombuffer(jpeg, np.uint8), cv2.IMREAD_COLOR)
        if img is None:
            raise ValueError("picture is not a decodable JPEG")
        h, w = img.shape[:2]
        infrared, chroma = self._infrared(img)
        grey = cv2.cvtColor(cv2.resize(img, (MOTION_W, MOTION_H), interpolation=cv2.INTER_AREA), cv2.COLOR_BGR2GRAY)
        grey = cv2.GaussianBlur(grey, (5, 5), 0)
        prev = self._prev.get(key)
        self._prev[key] = grey
        moved = (cv2.absdiff(grey, prev) > MOTION_DELTA) if prev is not None and prev.shape == grey.shape else None

        persons = []
        for (x, y, bw, bh), score in self._detect(img):
            x0, y0 = max(0.0, x / w), max(0.0, y / h)
            x1, y1 = min(1.0, (x + bw) / w), min(1.0, (y + bh) / h)
            if x1 <= x0 or y1 <= y0:
                continue
            moving = None
            if moved is not None:
                region = moved[int(y0 * MOTION_H):max(int(y1 * MOTION_H), int(y0 * MOTION_H) + 1),
                               int(x0 * MOTION_W):max(int(x1 * MOTION_W), int(x0 * MOTION_W) + 1)]
                moving = bool(region.size and region.mean() >= MOTION_FRACTION)
            if score < STRONG and not moving:
                continue                                   # weak and still: most likely an object, not a person
            persons.append({"x": round(x0, 4), "y": round(y0, 4), "w": round(x1 - x0, 4), "h": round(y1 - y0, 4),
                            "score": round(score, 2), "moving": moving})
        ms = (time.perf_counter() - t0) * 1000
        self.stats["runs"] += 1
        self.stats["total_ms"] += ms
        self.stats["last_ms"] = round(ms, 1)
        return {"persons": persons, "infrared": infrared, "chroma": round(chroma, 2),
                "motion_ref": moved is not None, "width": w, "height": h, "ms": round(ms, 1), "ts": time.time()}

    def _infrared(self, img) -> tuple[bool, float]:
        cv2, np = self._cv2, self._np
        small = cv2.resize(img, (64, 36), interpolation=cv2.INTER_AREA)
        ycc = cv2.cvtColor(small, cv2.COLOR_BGR2YCrCb).astype(np.int16)
        chroma = float(np.abs(ycc[..., 1:] - 128).mean())
        return chroma < IR_CHROMA, chroma

    def _detect(self, img) -> list[tuple[tuple[float, float, float, float], float]]:
        cv2, np = self._cv2, self._np
        h, w = img.shape[:2]
        r = min(INPUT / h, INPUT / w)
        canvas = np.full((INPUT, INPUT, 3), 114, np.uint8)
        nh, nw = int(round(h * r)), int(round(w * r))
        canvas[:nh, :nw] = cv2.resize(img, (nw, nh), interpolation=cv2.INTER_LINEAR)
        blob = canvas.transpose(2, 0, 1)[None].astype(np.float32)        # YOLOX 0.1.1rc0: BGR 0-255, no mean/std
        self._net.setInput(blob)
        out = self._net.forward()[0]
        grid, stride = self._grid
        xy = (out[:, :2] + grid) * stride
        wh = np.exp(np.clip(out[:, 2:4], -10, 10)) * stride
        score = out[:, 4] * out[:, 5]                                     # objectness x P(person)
        keep = score >= MIN_SCORE
        if not keep.any():
            return []
        boxes = np.concatenate([xy[keep] - wh[keep] / 2, wh[keep]], 1) / r
        scores = score[keep]
        idx = cv2.dnn.NMSBoxes(boxes.tolist(), scores.tolist(), MIN_SCORE, NMS_IOU)
        return [(tuple(float(v) for v in boxes[i]), float(scores[i])) for i in np.array(idx).flatten()]

    def status(self) -> dict[str, Any]:
        ok, err = self.available()
        runs = self.stats["runs"]
        return {"available": ok, "error": err, "model": self.model_path.name, "runs": runs,
                "avg_ms": round(self.stats["total_ms"] / runs, 1) if runs else None, "last_ms": self.stats["last_ms"]}

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)


def download(path: Path = MODEL_FILE) -> None:
    """Fetch the model from the YOLOX release and verify its checksum (run once at installation)."""
    from core.http import client

    async def fetch() -> bytes:
        async with client(timeout=120, follow_redirects=True) as c:
            r = await c.get(MODEL_URL)
            r.raise_for_status()
            return r.content
    path.parent.mkdir(parents=True, exist_ok=True)
    data = asyncio.run(fetch())
    digest = hashlib.sha256(data).hexdigest()
    if digest != MODEL_SHA256:
        raise SystemExit(f"checksum mismatch: got {digest}")
    tmp = path.with_suffix(".part")
    tmp.write_bytes(data)
    tmp.replace(path)
    print(f"saved {path} ({len(data)} bytes, sha256 ok)")


if __name__ == "__main__":
    import sys
    if "--download" in sys.argv:
        download()
    else:
        d = PersonDetector()
        print(d.status())
