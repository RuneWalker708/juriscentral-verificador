"""Liga o pacote de uma preservação da JurisCentral à âncora diária publicada – Preservação de Provas.

O verificar.py (que vem no pacote) confere o trecho da custódia por dentro. Este script confere que esse trecho é o
da cadeia do sistema: parte do selo do PACOTE (selo.json, não do site), baixa do verificador público os elos entre o
selo e a âncora do dia (só número, hora e resumos), recalcula cada um e confere que chegam ao elo carimbado da
âncora; depois confere o carimbo do tempo da âncora com o OpenSSL e a prova OpenTimestamps.

Precisa de Python 3 (só a biblioteca padrão), do OpenSSL e de internet (para o verificador público).

Uso:  python3 ancora.py PACOTE.zip|PASTA [--cadeia CADEIA.pem] [--openssl CAMINHO] [--servidor URL]

--cadeia: cadeia PEM baixada do site da própria carimbadora da âncora (independência total); sem ela, usa a que o
          verificador público entrega.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

SERVIDOR = "https://izssaqhftdnwyxwtmsjf.supabase.co/functions/v1/preservacao/publico"
SERVIDOR_HOMOLOGACAO = "https://itluoqjxriyvurgggqwf.supabase.co/functions/v1/preservacao/publico"
OTS_MAGICA = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_BITCOIN = b"\x05\x88\x96\x0d\x73\xd7\x19\x01"


class Placar:
    def __init__(self):
        self.falhas = 0

    def item(self, ok: bool, texto: str):
        print(f"  {'OK  ' if ok else 'ERRO'}  {texto}")
        self.falhas += not ok

    def nota(self, texto: str):
        print(f"        {texto}")


def baixar(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "juriscentral-ancora/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def ler_selo(alvo: Path) -> dict:
    if alvo.is_file() and alvo.suffix.lower() == ".zip":
        with zipfile.ZipFile(alvo) as z:
            return json.loads(z.read("selo.json").decode("utf-8"))
    return json.loads((alvo / "selo.json").read_text(encoding="utf-8"))


def achar_openssl(dado: str | None) -> str | None:
    if dado:
        return dado
    for c in (shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe",
              r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        if c and Path(c).exists():
            return c
    return None


def principal(alvo: Path, servidor: str, openssl: str | None, cadeia_externa: Path | None) -> int:
    p = Placar()
    selo = ler_selo(alvo)
    codigo = selo.get("codigo") or re.search(r"PRV-\d{4}-\d{6,}", json.dumps(selo)).group(0)
    cus = selo["custodia"]
    print(f"{codigo} – selo na custódia: nº {cus['seq']}, elo {cus['elo']}")

    try:
        pub = json.loads(baixar(f"{servidor}/codigo/{codigo}"))
    except urllib.error.HTTPError as e:
        print(f"\nO verificador público não achou {codigo} (HTTP {e.code}).")
        return 1
    anc = pub.get("ancoragem")
    if not anc:
        print("\nA âncora que cobre este selo ainda não saiu (sai às 23h55, UTC−3, do dia do selo). Rode de novo depois.")
        return 2
    print(f"Âncora de {anc['dia']}: nº {anc['seq']}, elo {anc['elo']}")

    print("\n1. Ligação do selo do pacote à âncora")
    trecho = json.loads(baixar(f"{servidor}/trecho/{int(cus['seq'])}/{int(anc['seq'])}"))
    ev = trecho.get("eventos") or []
    p.item(bool(ev) and ev[0]["elo"] == cus["elo"], "o trecho publicado começa no elo selado do pacote"
           if ev and ev[0]["elo"] == cus["elo"] else "o trecho publicado NÃO começa no elo selado do pacote")
    quebras = []
    for i, e in enumerate(ev):
        calc = hashlib.sha256(f"{e['elo_anterior']}|{e['seq']}|{e['em']}|{e['hash_conteudo']}".encode("utf-8")).hexdigest()
        if calc != e["elo"]:
            quebras.append(f"elo do nº {e['seq']}")
        if i and (e["elo_anterior"] != ev[i - 1]["elo"] or int(e["seq"]) != int(ev[i - 1]["seq"]) + 1):
            quebras.append(f"buraco antes do nº {e['seq']}")
    p.item(not quebras and bool(ev), f"{len(ev)} elos recalculados, sem buraco" if not quebras and ev
           else "trecho com problema: " + "; ".join(quebras[:5]))
    p.item(bool(ev) and ev[-1]["elo"] == anc["elo"], "o trecho chega ao elo da âncora" if ev and ev[-1]["elo"] == anc["elo"]
           else "o trecho NÃO chega ao elo da âncora")

    print("\n2. Carimbo do tempo da âncora (RFC 3161)")
    tmp = Path(tempfile.mkdtemp(prefix="ancora_"))
    try:
        tsr = tmp / "ancora.tsr"
        tsr.write_bytes(baixar(f"{servidor}/ancora/{anc['dia']}/carimbo.tsr"))
        cadeia = cadeia_externa
        if not cadeia:
            cadeia = tmp / "cadeia.pem"
            cadeia.write_bytes(baixar(f"{servidor}/ancora/{anc['dia']}/cadeia.pem"))
        if not openssl:
            p.item(False, "openssl não encontrado – o carimbo não foi conferido (use --openssl)")
        else:
            r = subprocess.run([openssl, "ts", "-verify", "-digest", anc["elo"], "-in", str(tsr), "-CAfile", str(cadeia),
                                "-untrusted", str(cadeia)], capture_output=True, text=True)
            ok = r.returncode == 0 and "Verification: OK" in r.stdout
            info = subprocess.run([openssl, "ts", "-reply", "-in", str(tsr), "-text"], capture_output=True, text=True).stdout
            quando = re.search(r"^Time stamp:\s*(.+)$", info, re.M)
            tsa = re.search(r"CN\s*=\s*([^/,\n]+)", info)
            p.item(ok, f"assinatura válida sobre o elo da âncora – {quando.group(1).strip() if quando else '?'}" if ok
                   else "o carimbo NÃO confere com o elo da âncora: " + ((r.stdout + r.stderr).strip().splitlines() or ["?"])[-1][:120])
            p.nota(f"carimbadora: {tsa.group(1).strip() if tsa else '?'} · cadeia: "
                   f"{'a informada (--cadeia)' if cadeia_externa else 'a do verificador público'}")

        print("\n3. OpenTimestamps da âncora")
        ots = baixar(f"{servidor}/ancora/{anc['dia']}/prova.ots")
        cabeca = ots.startswith(OTS_MAGICA) and ots[len(OTS_MAGICA)] == 1 and ots[len(OTS_MAGICA) + 1] == 0x08
        digest = ots[len(OTS_MAGICA) + 2:len(OTS_MAGICA) + 34].hex() if cabeca else ""
        p.item(digest == anc["elo"], "a prova é do elo da âncora" if digest == anc["elo"] else "a prova NÃO é do elo da âncora")
        if OTS_BITCOIN in ots:
            p.nota(f"com atestação no Bitcoin{' (bloco ' + str(anc['bitcoin_bloco']) + ')' if anc.get('bitcoin_bloco') else ''}: "
                   f"confira com 'ots verify -d {anc['elo']} prova.ots' ou em opentimestamps.org")
        else:
            p.nota("ainda pendente nos calendários (completa-se em algumas horas)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n{'LIGADO À ÂNCORA' if p.falhas == 0 else f'{p.falhas} PROBLEMA(S) ENCONTRADO(S)'}")
    return 0 if p.falhas == 0 else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass
    ap = argparse.ArgumentParser(description="Liga o pacote da Preservação de Provas à âncora diária publicada")
    ap.add_argument("alvo", type=Path, help="o pacote .zip ou a pasta extraída")
    ap.add_argument("--cadeia", type=Path, help="cadeia PEM da carimbadora da âncora, baixada do site dela")
    ap.add_argument("--openssl", help="caminho do openssl, se não estiver no PATH")
    ap.add_argument("--servidor", default=SERVIDOR, help="endereço da API pública (padrão: a oficial)")
    ap.add_argument("--homologacao", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    sys.exit(principal(a.alvo, SERVIDOR_HOMOLOGACAO if a.homologacao else a.servidor.rstrip("/"), achar_openssl(a.openssl), a.cadeia))
