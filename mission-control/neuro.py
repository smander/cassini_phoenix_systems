"""The neural check at run time, in numpy only (no PyTorch in the image).

It runs the model tools/train_neuro.py wrote (model/neuro.npz and neuro.json): an LSTM over a window of packets,
additive attention over its states, a prediction of the next packet's features. A packet's error is the mean squared
difference between the prediction and its normalised features; a file's score is its highest packet error.

  m = load()                 # model/ next to this file, or load(dir)
  m.score(data)              # {"scored", "reason", "score", "threshold", "anomalous", "top_packets", "packets"}
  score_file(path, m)

The same numbers as train_neuro.packet_errors (tests/test_neuro.py checks it against PyTorch and against Phase 1's
measured scores).
"""
import json
import os

import numpy as np

import neuro_features

DEFAULT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model")
CHUNK = 1024
TOP = 5


def _sigmoid(x):
    return 0.5 * (1.0 + np.tanh(0.5 * x))


class Model:
    def __init__(self, meta, weights):
        self.meta = meta
        self.features = list(meta["features"])
        self.window = int(meta["window"])
        self.hidden = int(meta["hidden"])
        self.layers = int(meta["layers"])
        self.threshold = float(meta["threshold"])
        self.data_take = meta.get("data_take")
        self.mean = np.asarray(meta["mean"], dtype=np.float64)
        self.std = np.asarray(meta["std"], dtype=np.float64)
        w = {k: np.asarray(v, dtype=np.float64) for k, v in weights.items()}
        self.lstm = [(w["lstm.weight_ih_l%d" % i], w["lstm.weight_hh_l%d" % i],
                      w["lstm.bias_ih_l%d" % i] + w["lstm.bias_hh_l%d" % i]) for i in range(self.layers)]
        self.W_a, self.b_a = w["W_a.weight"], w["W_a.bias"]
        self.U_a = w["U_a.weight"]
        self.v = w["v.weight"][0]
        self.out_w, self.out_b = w["out.weight"], w["out.bias"]
        f = len(self.features)
        if self.mean.shape != (f,) or self.std.shape != (f,) or self.out_w.shape != (f, 2 * self.hidden):
            raise ValueError("the model's sizes disagree with its feature list")

    def predict(self, x):
        """the next packet's features for each window x (B, W, F) -> (B, F)"""
        h = x
        H = self.hidden
        for w_ih, w_hh, b in self.lstm:
            B, W, _ = h.shape
            gx = h @ w_ih.T + b                                  # (B, W, 4H), PyTorch's gate order i, f, g, o
            ht = np.zeros((B, H))
            ct = np.zeros((B, H))
            hs = np.empty((B, W, H))
            for t in range(W):
                g = gx[:, t] + ht @ w_hh.T
                i, f, gg, o = _sigmoid(g[:, :H]), _sigmoid(g[:, H:2 * H]), np.tanh(g[:, 2 * H:3 * H]), _sigmoid(g[:, 3 * H:])
                ct = f * ct + i * gg
                ht = o * np.tanh(ct)
                hs[:, t] = ht
            h = hs
        last = h[:, -1]
        e = np.tanh(h @ self.W_a.T + self.b_a + (last @ self.U_a.T)[:, None, :]) @ self.v     # (B, W)
        e = e - e.max(1, keepdims=True)
        a = np.exp(e)
        a /= a.sum(1, keepdims=True)
        ctx = (a[:, :, None] * h).sum(1)
        return np.concatenate([ctx, last], 1) @ self.out_w.T + self.out_b

    def packet_errors(self, Xn):
        """the error of packets W..n-1 of the normalised features Xn (n, F)"""
        W = self.window
        n = len(Xn) - W
        out = np.empty(max(n, 0))
        for s in range(0, max(n, 0), CHUNK):
            k = min(CHUNK, n - s)
            idx = np.arange(s, s + k)[:, None] + np.arange(W)[None, :]
            # numpy 2.0 on macOS (Accelerate) warns on ordinary matrix products: silenced, the result is checked
            with np.errstate(divide="ignore", over="ignore", invalid="ignore"):
                p = self.predict(Xn[idx])
            out[s:s + k] = ((p - Xn[s + W:s + W + k]) ** 2).mean(1)
        if not np.isfinite(out).all():
            raise ValueError("the model's output is not finite")
        return out

    def score(self, data):
        res = {"scored": False, "reason": None, "score": None, "threshold": self.threshold, "anomalous": False,
               "top_packets": [], "packets": 0}
        X, info = neuro_features.extract(data)
        res["packets"] = int(len(X))
        if len(X) == 0:
            res["reason"] = "does not parse"
            return res
        if self.data_take is not None and info.get("data_take") is not None and info["data_take"] != self.data_take:
            res["reason"] = "another data take"
            return res
        if len(X) <= self.window:
            res["reason"] = "too short to score"
            return res
        e = self.packet_errors((np.asarray(X, dtype=np.float64) - self.mean) / self.std)
        order = np.argsort(-e, kind="stable")[:TOP]
        res.update(scored=True, score=float(e.max()), anomalous=bool(e.max() > self.threshold),
                   top_packets=[[int(i) + self.window, float(e[i])] for i in order])
        return res


def load(model_dir=DEFAULT_DIR):
    """the model in model_dir (neuro.json and neuro.npz); ValueError in one line when it cannot be read"""
    try:
        with open(os.path.join(model_dir, "neuro.json"), encoding="utf-8") as f:
            meta = json.load(f)
        with np.load(os.path.join(model_dir, "neuro.npz")) as z:
            weights = {k: z[k] for k in z.files}
        return Model(meta, weights)
    except Exception as e:                      # noqa: BLE001 - an empty or cut-off npz raises EOFError, BadZipFile...
        raise ValueError("%s: %s" % (model_dir, e if not isinstance(e, KeyError) else "missing %s" % e)) from None


def score_file(path, model):
    with open(path, "rb") as f:
        return model.score(f.read())
