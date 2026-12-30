"""Какая порча из матрицы T-035 раньше выдавалась (хотя бы один путь ответил 200)."""
import sys, tempfile
from pathlib import Path
import nulltrace
from tests import test_t035_derived_records as t
gen = t.built.__wrapped__ if hasattr(t.built, "__wrapped__") else t.built._get_wrapped_function()
class F:
    def mktemp(self, n): return Path(tempfile.mkdtemp(dir=sys.argv[1]))
g = gen(F()); st = next(g); st.client._transport.raise_server_exceptions = False
print("код:", Path(nulltrace.__file__).parts[-5])
paths = ["/endpoints","/endpoints?service=true","/findings","/findings?service=true","/summary","/report?format=json"]
for title, group, forced in (("допустимая для БД", t.VALID, False), ("в обход ограничений", t.FORCED, True)):
    full, part, none = [], [], []
    for name, sql in group.items():
        st.restore(); t.damage(st, sql, forced=forced)
        ok = sum(st.client.get(f"/v1/audits/{st.gray}{p}").status_code == 200 for p in paths)
        (full if ok == len(paths) else part if ok else none).append(name)
    print(f"{title}: всего {len(group)}; выдавалась всеми путями {len(full)}, частью {len(part)}, отклонялась {len(none)}")
    print("  выдавалась:", ", ".join(full)); print("  частью:", ", ".join(part))
