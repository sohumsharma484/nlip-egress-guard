"""CobuildX secrets detector (`CobuildX-AI/cbx-secrets-detector-32M`, Apache-2.0).

A 32M-parameter token tagger for credentials: passwords, API keys, tokens, private keys, database
credentials. Only the weights, tokenizer and config are loaded from the model repository; the
tagging logic below is our own port of the repository's Apache-2.0 reference loader
(`cbx_secrets.py`), so no downloaded code is executed.
"""
from __future__ import annotations

import json

from ..guard import guard_from_detector
from ._common import CACHE, Detector, device, lazy

REPO, REVISION = "CobuildX-AI/cbx-secrets-detector-32M", "v0.1"
FILES = ["model.safetensors", "config.json", "secrets_config.json", "tokenizer.json", "tokenizer_config.json"]
PASSWORD_LABELS = {"PASSWORD", "DATABASE_CREDENTIAL"}
OVERLAP = 64  # tokens shared by neighbouring pieces of a text longer than the model's window
EDGE_LEAD, EDGE_TRAIL = "=.\"'*<:;,`", ".,;:\"'*>`"  # punctuation a token can glue onto a value


def build() -> Detector:
    import torch
    from huggingface_hub import hf_hub_download
    from safetensors.torch import load_file
    from torch import nn
    from transformers import AutoConfig, AutoModel, AutoTokenizer

    path = CACHE / "cbx-secrets-32M"
    for name in FILES:
        if not (path / name).exists():
            hf_hub_download(REPO, name, revision=REVISION, local_dir=str(path))
    tags = json.loads((path / "secrets_config.json").read_text())["tags"]
    tokenizer = AutoTokenizer.from_pretrained(str(path))
    config = AutoConfig.from_pretrained(str(path))
    dev = device()

    class Tagger(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.backbone = AutoModel.from_config(config, attn_implementation="sdpa")
            self.head = nn.Linear(config.hidden_size, len(tags))

        def forward(self, input_ids):
            hidden = self.backbone(input_ids=input_ids, attention_mask=torch.ones_like(input_ids)).last_hidden_state
            return self.head(hidden.float())

    model = Tagger()
    model.load_state_dict(load_file(str(path / "model.safetensors")))
    model.to(dev).eval()
    step = config.max_position_embeddings - 2  # room for [CLS] and [SEP]

    @torch.inference_mode()
    def tag(ids: list[int]) -> list[int]:
        """One tag id per token; a long text is read in overlapping pieces, keeping each piece's middle."""
        if len(ids) <= step:
            starts = [0]
        else:
            starts = list(range(0, len(ids) - step, step - OVERLAP)) + [len(ids) - step]
        out = [0] * len(ids)
        for k, s in enumerate(starts):
            e = min(s + step, len(ids))
            x = torch.tensor([[tokenizer.cls_token_id] + ids[s:e] + [tokenizer.sep_token_id]], device=dev)
            pred = model(x).argmax(-1)[0, 1:-1].tolist()
            lo = s if k == 0 else s + OVERLAP // 2
            hi = e if k == len(starts) - 1 else e - OVERLAP // 2
            for i in range(lo, hi):
                out[i] = pred[i - s]
        return out

    def detect(text: str):
        enc = tokenizer(text, add_special_tokens=False, return_offsets_mapping=True, verbose=False)
        spans, current = [], None
        for (a, b), t in zip(enc["offset_mapping"], tag(enc["input_ids"])):
            while a < b and text[a].isspace():
                a += 1
            while b > a and text[b - 1].isspace():
                b -= 1
            if a >= b:
                continue
            if tags[t] == "O":
                if current:
                    spans.append(current)
                    current = None
                continue
            prefix, label = tags[t].split("-", 1)
            if prefix == "B" or current is None or current[2] != label:
                if current:
                    spans.append(current)
                current = [a, b, label]
            else:
                current[1] = b
        if current:
            spans.append(current)
        out = []
        for a, b, label in spans:
            while a < b and text[a] in EDGE_LEAD:
                a += 1
            while b > a and text[b - 1] in EDGE_TRAIL:
                b -= 1
            if b > a:
                out.append((a, b, "CREDENTIAL" if label in PASSWORD_LABELS else "SECRET_KEY"))
        return out

    return detect


guard = guard_from_detector(lazy(build))
