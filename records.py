"""Recognize a card by its exact body, never by a provider-controlled display name."""
from __future__ import annotations

from dataclasses import asdict

from base import digest, now, persist, recover, require, title
from sources import GENERATED


def fingerprint(raw):
    # The native text importer can change BOM, line endings and final newline.
    return digest(raw.removeprefix(b"\xef\xbb\xbf").replace(b"\r\n", b"\n").rstrip(b"\n"))


def registry(paths):
    data = recover(paths.captures, {})
    require(isinstance(data, dict), "无法读取本机新卡记录，请保留原文件。")
    return data


def evidence(view, plan, method, payload):
    return dict(plan_uid=plan.uid, name=plan.name, previous=plan.previous,
                previous_name=view.current_name, at=now(), mode=method, changes=[],
                recommendations=plan.changes, recipe=asdict(plan.recipe),
                plan_stamp=plan.stamp, rules_hash=plan.rules_hash,
                payload_hash=fingerprint(payload), home=str(view.paths.home.resolve()),
                prior=[k for k,v in view.cards.items() if v.get("type") in ("local","remote")])


def remember(view, plan, method, payload):
    """Write a sealed receipt before the independent app may take ownership."""
    data = registry(view.paths)
    rec = evidence(view, plan, method, payload)
    data[plan.uid] = rec
    persist(view.paths.captures, data)
    return rec


def bind(paths, rec, card):
    data = registry(paths)
    entry = data.get(rec["plan_uid"])
    require(entry and entry["payload_hash"] == rec["payload_hash"], "本机记录已更改，请重读卡片。")
    entry.update(uid=card["uid"], file=card["file"], name=title(card.get("name")) or rec["name"])
    persist(paths.captures, data)


def forget(paths, plan):
    data = registry(paths)
    if plan.uid in data and not data[plan.uid].get("uid"):
        del data[plan.uid]
        persist(paths.captures, data)


def lookup(paths, receipts, card, raw):
    uid = card["uid"]
    if GENERATED.fullmatch(uid):
        rec = recover(paths.history / (uid+".dpapi"))
        if not rec or rec.get("uid") != uid:
            return None, True
        h = rec.get("created",{}).get(card["file"])
        if not h or h != digest(raw):
            return None, True
        return dict(rec, file=card["file"], name=title(card.get("name")) or rec["name"]), False
    if not receipts:
        return None, False
    h = fingerprint(raw)
    home = str(paths.home.resolve())
    for rec in reversed(list(receipts.values())):
        if rec.get("home") != home or uid in rec["prior"]:
            continue
        if rec.get("uid") and rec["uid"] != uid:
            continue
        if rec["payload_hash"] == h:
            return dict(rec, uid=uid, file=card["file"], name=title(card.get("name")) or rec["name"]), False
        if rec.get("uid") == uid:
            return None, True
    return None, False


def duplicate(view, plan):
    h = fingerprint(plan.payload)
    return next((r for r in view.managed.values() if r.get("payload_hash") == h), None)
