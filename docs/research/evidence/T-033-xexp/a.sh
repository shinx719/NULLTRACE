# T-033, эксперимент A: временные сертификаты и ключи (удаляются), ZAP и синтетический узел в internal-сети. Аргумент - каталог сценариев.
# Имена уникальны; удаляется только созданное этим запуском (по ID).
set -u; W=$(mktemp -d); P=nt-t033a-$(openssl rand -hex 4); H="$1"; Z=""; L=""; NET=""
trap 'for c in $Z $L; do docker rm -f "$c" >/dev/null 2>&1; done; [ -n "$NET" ] && docker network rm "$NET" >/dev/null 2>&1; rm -rf "$W"' EXIT
cd "$W"; mkdir c; cd c
ca(){ openssl req -x509 -newkey rsa:2048 -nodes -keyout $1.key -out $1.crt -subj "/CN=$1" -days 2 -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null; }
leaf(){ openssl req -newkey rsa:2048 -nodes -keyout $1.key -out $1.csr -subj "/CN=$2" 2>/dev/null
 printf "subjectAltName=DNS:$2\nextendedKeyUsage=serverAuth\n" > e; openssl x509 -req -in $1.csr -CA $3.crt -CAkey $3.key -CAcreateserial -out $1.crt -extfile e $4 2>/dev/null; }
ca realca; ca otherca; ca areaca
leaf good site.test realca "-days 2"; leaf wrongname other.test realca "-days 2"; leaf selfsigned site.test otherca "-days 2"; leaf area site.test areaca "-days 2"
leaf expired site.test realca "-days 1"; : > idx; echo 01 > ser
printf '[ca]\ndefault_ca=d\n[d]\ndatabase=idx\nserial=ser\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\nx509_extensions=e\n[p]\ncommonName=supplied\n[e]\nsubjectAltName=DNS:site.test\n' > ca.cnf
rm expired.crt; openssl ca -batch -config ca.cnf -cert realca.crt -keyfile realca.key -in expired.csr -out expired.crt -startdate 20200101000000Z -enddate 20200102000000Z -notext 2>&1 | grep -i error
[ -s expired.crt ] || echo "expired.crt не создан"
chmod 644 *; cd ..; K=$(openssl rand -hex 24); printf %s "$K" > key; chmod 644 key; chmod 755 "$W" c
NET=$(docker network create --internal --subnet 10.239.33.0/28 $P) || exit 1
Z=$(docker run -d --name $P-zap --network $P --memory 1500m --cpus 2 --cap-drop ALL --security-opt no-new-privileges -e ZAP_HEAP=768m -v "$W/key:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev) || exit 1
L=$(docker create --name $P-lab --network $P --memory 256m --cap-drop ALL -v "$W/c:/certs:ro" -v "$H/tls_lab.py:/x.py:ro" python:3.12-slim python -I /x.py $P-zap "$K") || exit 1
docker start -a "$L" 2>&1
