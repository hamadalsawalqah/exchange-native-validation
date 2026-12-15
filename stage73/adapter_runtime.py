"""Generated adapters embed this independent JSON exchange runtime.

Domain: canonical lowercase Latin-1 header names and Latin-1 values.
A bounded consumer operation grammar is supported, not arbitrary ASGI calls.
"""
from __future__ import annotations
import json

KINDS = ('first', 'grouped', 'ordered')

def normalize_key(key):
    return str(key).lower()

def projected(raw, readable):
    allowed = set(readable)
    return [(normalize_key(k), v) for k, v in raw if normalize_key(k) in allowed]

def encode(raw, kind, readable):
    assert kind in KINDS, kind
    entries = projected(raw, readable)
    if kind == 'ordered':
        data = [[k, v] for k, v in entries]
    else:
        data = {}
        for k, v in entries:
            if kind == 'first':
                data.setdefault(k, v)
            else:
                data.setdefault(k, []).append(v)
    return {'kind': kind, 'data': data}

def decode(transport):
    kind, data = transport['kind'], transport['data']
    if kind == 'ordered':
        return [(k, v) for k, v in data]
    if kind == 'first':
        return [(k, v) for k, v in data.items()]
    if kind == 'grouped':
        return [(k, v) for k, values in data.items() for v in values]
    raise ValueError('Unknown representation')

def cost(transport):
    return len(json.dumps(transport, separators=(',', ':'), ensure_ascii=True).encode('utf-8'))

def step(transport, op, readable, writable):
    """Pure transport step: returns (observation, updated transport).

    Explicit principal access list comes from external policy, NOT inferred
    from Starlette's framework code. Denial is checked before any mutation.
    """
    t = {'kind':transport['kind'], 'data': json.loads(json.dumps(transport['data']))}
    kind, data = t['kind'], t['data']
    name = op['op']
    key = normalize_key(op.get('key', ''))
    reads = set(readable)
    writes = set(writable)
    if name not in ('get', 'getlist', 'append', 'set', 'delete', 'items'):
        raise ValueError('Unknown operation: ' + name)
    if name == 'items':
        return decode(t), t
    if name in ('get', 'getlist') and key not in reads:
        return {'denied':'read'}, t
    if name in ('set','append','delete') and key not in writes:
        return {'denied':'write'}, t
    if name == 'get':
        if kind == 'ordered':
            return next((v for k,v in data if k == key), None), t
        if kind == 'grouped':
            return data.get(key, [None])[0], t
        return data.get(key), t
    if name == 'getlist':
        if kind == 'ordered':
            return [v for k,v in data if k == key], t
        if kind == 'grouped':
            return list(data.get(key, [])), t
        return [data[key]] if key in data else [], t
    if name == 'delete':
        if kind == 'ordered':
            t['data'] = [[k,v] for k,v in data if k != key]
        else:
            data.pop(key, None)
        return 'ok', t
    val = op['value']
    if name == 'append':
        if kind == 'ordered':
            data.append([key, val])
        elif kind == 'grouped':
            data.setdefault(key, []).append(val)
        else:
            data.setdefault(key, val)
        return 'ok', t
    if name == 'set':
        if kind == 'ordered':
            existing = [i for i, (k,v) in enumerate(data) if k == key]
            if not existing:
                data.append([key, val])
            else:
                first = existing[0]
                t['data'] = [[k, (val if i == first else v)] for i,(k,v) in enumerate(data) if k != key or i == first]
        elif kind == 'grouped':
            data[key] = [val]
        else:
            data[key] = val
        return 'ok', t
    raise AssertionError(name)
