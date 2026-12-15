# Models

`yolox_tiny.onnx` — YOLOX-tiny object detector (Megvii, https://github.com/Megvii-BaseDetection/YOLOX),
license Apache-2.0, trained on COCO. NEXUS uses only class 0 (person) for the CCTV person overlay
(cameras/person_detector.py).

- Source: https://github.com/Megvii-BaseDetection/YOLOX/releases/download/0.1.1rc0/yolox_tiny.onnx
- SHA-256: 427cc366d34e27ff7a03e2899b5e3671425c262ea2291f88bb942bc1cc70b0f7 (checked at every start)
- Re-download: `.venv/bin/python -m cameras.person_detector --download`
