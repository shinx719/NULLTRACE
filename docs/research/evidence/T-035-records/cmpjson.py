import json, sys
a, b = (json.load(open(p, encoding="utf-8")) for p in sys.argv[1:3]); mode = sys.argv[3]
def sub(x, y):
    if isinstance(x, dict): return isinstance(y, dict) and all(k in y and sub(v, y[k]) for k, v in x.items())
    if isinstance(x, list): return isinstance(y, list) and len(x) == len(y) and all(map(sub, x, y))
    return x == y
bad = [k for k in a if k not in b or (a[k] != b[k] if mode == "equal" else not (a[k][0] == b[k][0] and (isinstance(a[k][1], str) or sub(a[k][1], b[k][1]))))]
print(mode, "ключей", len(a), len(b), "расхождений", len(bad), bad[:3])
