"""Normalize explicit profile evidence without resolving environment references."""
import re

from .model import is_env_ref


def mapping(value):
    return value if isinstance(value, dict) else {}


def _is_literal_secret(value):
    if is_env_ref(value):
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return bool(value)


def _resolve_provider(item):
    if isinstance(item, str):
        if "/" in item:
            vendor = item.split("/", 1)[0].strip()
            return vendor if vendor and vendor.lower() != "auto" else None
        return None
    if isinstance(item, dict):
        prov = item.get("provider")
        if isinstance(prov, str) and prov.strip().lower() not in ("", "auto"):
            return prov.strip()
        for key in ("primary", "default", "model"):
            val = item.get(key)
            if isinstance(val, str) and "/" in val:
                vendor = val.split("/", 1)[0].strip()
                if vendor and vendor.lower() != "auto":
                    return vendor
    return None


def normalize(e):
    cfg = e.config.copy()
    e.config = cfg
    defaults = mapping(mapping(cfg.get("agents")).get("defaults"))
    model = defaults.get("model", cfg.get("model"))
    info = mapping(model)
    if isinstance(model, str):
        info = {"primary": model}
    primary_provider = _resolve_provider(info)
    if isinstance(cfg.get("provider"), str) and cfg["provider"].strip().lower() in ("", "auto"):
        cfg.pop("provider", None)
    if primary_provider:
        cfg.setdefault("provider", primary_provider)
    alternatives = info.get("fallbacks", cfg.get("fallback_models"))
    if alternatives is None and isinstance(cfg.get("fallback_model"), dict):
        alternatives = [cfg["fallback_model"]]
    if isinstance(alternatives, list):
        providers = []
        for item in alternatives:
            resolved = _resolve_provider(item)
            if resolved:
                providers.append(resolved)
            else:
                break
        else:
            if providers or alternatives == []:
                cfg.setdefault("fallback_providers", providers)
    recorded = {k: source[k] for source in (defaults, mapping(cfg.get("agent")), cfg)
                for k in ("reasoning_effort", "thinkingDefault", "cache", "cache_ttl",
                          "cacheRetention", "model_reasoning_effort") if k in source}
    if recorded:
        cfg.setdefault("runtime_defaults", recorded)
    for provider in (*mapping(mapping(cfg.get("models")).get("providers")).values(),
                     *mapping(cfg.get("providers")).values()):
        provider = mapping(provider)
        key_val = provider.get("apiKey") if "apiKey" in provider else provider.get("api_key")
        if _is_literal_secret(key_val) and not provider.get("proxy"):
            cfg.setdefault("direct_api_key", True)
    key_candidates = [v for container in (cfg, info) for k in ("apiKey", "api_key")
                      if k in container for v in (container[k],)]
    if key_candidates:
        cfg["api_key"] = any(_is_literal_secret(v) for v in key_candidates)
    for key, value in mapping(cfg.get("env")).items():
        if re.fullmatch(r"\w+_API_KEY", key) and _is_literal_secret(value):
            e.direct_key = True
    if any(k.startswith("mcp_servers.") for k in cfg):
        cfg.setdefault("mcp_servers", True)
    if e.harness == "ollama":
        host = cfg.get("OLLAMA_HOST")
        if isinstance(host, str):
            match = re.fullmatch(r"(?:https?://)?(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::\]|\[::1\])(?::\d+)?", host)
            if match:
                cfg.setdefault("bind", match[1].strip("[]"))
