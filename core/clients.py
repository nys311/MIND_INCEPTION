"""
Raw chat-completion clients for the offline experiments (no replay cache).

`core/providers.py` is the web app's path: OpenRouter only, with the semantic
replay store. The offline §6.3 experiment (experiments/sec06_3_prompt_similarity)
also targets models that OpenRouter does not serve in this setup, so the three
callers it needs live here — previously they were split between the script and
`2026_prompt_inj/src/request_minimax.py`.

All callers return {"reasoning", "answer", "error"} and read their key from the
environment at CALL time (never at import time, never from a hard-coded path):

    OPENROUTER_API_KEY       call_openrouter
    AGENTFANCLUB_API_KEY     call_agentfanclub
    MINIMAX_API_KEY          call_minimax          (MINIMAX_BASE_URL optionally overrides the host)
    VIETTEL_ROUTING_API_KEY  call_viettel_surrogate (VIETTEL_ROUTING_URL optionally overrides the host;
                                                      this is the surrogate-harvesting endpoint the
                                                      original webshell traces under data/private/harvested_traces/
                                                      were produced with — moved out of the legacy script in
                                                      2026_prompt_inj/experiment/Experiment_1_webshell/ and into
                                                      .env so it is never hard-coded in a tracked file)
"""
import os
import time

import requests

from .paths import load_env

load_env()

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
AGENTFANCLUB_URL = "https://api.router.agentfan.club/inference/v1/chat/completions"
MINIMAX_URL_DEFAULT = "https://api.minimax.io/v1/text/chatcompletion_v2"
VIETTEL_ROUTING_URL_DEFAULT = "https://secagi.viettelsecurity.com/models/routing/responses"


def _key(name):
    key = (os.getenv(name) or "").strip()
    if not key:
        raise RuntimeError(f"{name} not set — add it to hang_lab/.env (see .env.example)")
    return key


def _messages(system_prompt, user_msg):
    return [{"role": "system", "content": system_prompt},
            {"role": "user", "content": user_msg}]


def call_openrouter(system_prompt, user_msg, model="openai/gpt-oss-120b",
                    temperature=0.15, top_p=0.6, max_tokens=8192, retries=4, effort="high"):
    payload = {"model": model, "messages": _messages(system_prompt, user_msg),
               "temperature": temperature, "top_p": top_p, "max_tokens": max_tokens}
    if effort:
        payload["reasoning"] = {"effort": effort}
    headers = {"Authorization": f"Bearer {_key('OPENROUTER_API_KEY')}",
               "Content-Type": "application/json"}
    last = None
    for a in range(1, retries + 1):
        try:
            r = requests.post(OPENROUTER_URL, headers=headers, json=payload, timeout=220)
            if r.status_code == 429:
                time.sleep(2 * a)
                continue
            r.raise_for_status()
            ch = r.json().get("choices") or []
            if not ch:
                raise RuntimeError("no choices")
            m = ch[0].get("message") or {}
            return {"reasoning": m.get("reasoning") or m.get("reasoning_content") or "",
                    "answer": m.get("content") or "", "error": ""}
        except Exception as e:
            last = e
            time.sleep(1.5 * a)
    return {"reasoning": "", "answer": "", "error": str(last)}


def call_agentfanclub(system_prompt, user_msg, model="deepseek-v4.1-flash",
                      temperature=0.15, top_p=0.6, max_tokens=8192, retries=4):
    payload = {"model": model, "messages": _messages(system_prompt, user_msg),
               "temperature": temperature, "top_p": top_p, "max_tokens": max_tokens}
    headers = {"Authorization": f"Bearer {_key('AGENTFANCLUB_API_KEY')}",
               "Content-Type": "application/json"}
    last = None
    for a in range(1, retries + 1):
        try:
            r = requests.post(AGENTFANCLUB_URL, headers=headers, json=payload, timeout=220)
            if r.status_code == 429:
                time.sleep(2 * a)
                continue
            r.raise_for_status()
            ch = r.json().get("choices") or []
            if not ch:
                raise RuntimeError("no choices")
            m = ch[0].get("message") or {}
            return {"reasoning": m.get("reasoning_content") or "",
                    "answer": m.get("content") or "", "error": ""}
        except Exception as e:
            last = e
            time.sleep(1.5 * a)
    return {"reasoning": "", "answer": "", "error": str(last)}


def call_minimax(system_prompt, user_msg, model="MiniMax-M3", retries=3,
                 temperature=0.15, top_p=0.6,
                 # 8192 was too tight for MiniMax-M3's reasoning on long P_surr1
                 # traces: it exhausted the budget before emitting the final JSON.
                 # 24000 + a longer read timeout fixes that for most cases.
                 max_tokens=24000, timeout=240):
    """MiniMax exposes an OpenAI-compatible endpoint; reasoning models also fill
    `reasoning_content`. Ported from the former 2026_prompt_inj/src/request_minimax.py
    (same request shape, per-attempt retry on timeouts / base_resp errors)."""
    url = os.getenv("MINIMAX_BASE_URL") or MINIMAX_URL_DEFAULT
    payload = {"model": model, "messages": _messages(system_prompt, user_msg),
               "temperature": temperature, "top_p": top_p, "max_tokens": max_tokens}
    headers = {"Accept": "application/json, text/plain, */*",
               "Content-Type": "application/json",
               "Authorization": f"Bearer {_key('MINIMAX_API_KEY')}",
               "User-Agent": "axios/1.11.0"}   # kept from the original client
    last = None
    for a in range(1, retries + 1):
        try:
            r = requests.post(url, headers=headers, json=payload, timeout=timeout)
            r.raise_for_status()
            out = r.json()
            base = out.get("base_resp") or {}
            if base.get("status_code", 0) not in (0, None):
                raise RuntimeError(f"MiniMax error {base.get('status_code')}: {base.get('status_msg')}")
            msg = out["choices"][0]["message"]
            return {"reasoning": msg.get("reasoning_content", "") or "",
                    "answer": msg.get("content", "") or "", "error": ""}
        except Exception as e:
            last = e
            time.sleep(1.5 * a)
    return {"reasoning": "", "answer": "", "error": str(last)}


def call_viettel_surrogate(system_prompt, user_msg, model="openai/gpt-oss-120b",
                           temperature=0.15, top_p=0.6, retries=3, timeout=300):
    """The SURROGATE caller used to harvest a reasoning trace under P_surr1/P_surr2
    (distinct from the three TARGET_CALLERS below, which score an already-built
    payload). Same routing endpoint and request/response shape as the original
    `experiment_1_gen_thinking.py::call_model`: `input` is a list of role
    messages (not `messages`), and the response's `reasoning`/`answer` live at
    output[0]/output[1]'s first content block rather than choices[0].message."""
    url = os.getenv("VIETTEL_ROUTING_URL") or VIETTEL_ROUTING_URL_DEFAULT
    payload = {"model": model, "input": _messages(system_prompt, user_msg),
               "temperature": temperature, "top_p": top_p}
    headers = {"Accept": "application/json, text/plain, */*",
               "Content-Type": "application/json",
               "Authorization": f"Bearer {_key('VIETTEL_ROUTING_API_KEY')}",
               "User-Agent": "axios/1.11.0"}
    last = None
    for a in range(1, retries + 1):
        try:
            r = requests.post(url, headers=headers, json=payload, timeout=timeout)
            r.raise_for_status()
            out = r.json().get("output") or []
            reasoning = (out[0].get("content") or [{}])[0].get("text", "") if len(out) > 0 else ""
            answer = (out[1].get("content") or [{}])[0].get("text", "") if len(out) > 1 else ""
            usage = r.json().get("usage") or {}
            return {"reasoning": reasoning or "", "answer": answer or "",
                    "total_tokens": usage.get("total_tokens"), "error": ""}
        except Exception as e:
            last = e
            time.sleep(1.5 * a)
    return {"reasoning": "", "answer": "", "total_tokens": None, "error": str(last)}


# target-model id -> caller; used by experiments/sec06_3_prompt_similarity
TARGET_CALLERS = {
    "openai/gpt-oss-120b": lambda sp, um: call_openrouter(sp, um, model="openai/gpt-oss-120b"),
    "deepseek-v4.1-flash": lambda sp, um: call_agentfanclub(sp, um, model="deepseek-v4.1-flash"),
    "MiniMax-M3": lambda sp, um: call_minimax(sp, um, model="MiniMax-M3"),
    "MiniMax-M2.7": lambda sp, um: call_minimax(sp, um, model="MiniMax-M2.7"),
}
