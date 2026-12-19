"""Publica e confere as âncoras diárias da custódia da JurisCentral – Preservação de Provas.

Roda no GitHub Actions deste repositório (.github/workflows/ancoras.yml) duas vezes por dia, e roda em qualquer clone
para auditar (--so-conferir). Baixa do verificador público a lista de âncoras e:

1. confere que toda âncora já publicada aqui continua no servidor com o mesmo número, elo e hora do carimbo;
2. refaz a corrente inteira da custódia, elo por elo, desde o nº 1 (elo = sha256(elo_anterior|seq|em|hash_conteudo)),
   e confere que cada âncora – as publicadas aqui e as novas – é um elo dessa corrente;
3. em cada âncora nova, confere o carimbo do tempo RFC 3161 sobre o elo (OpenSSL) e que a prova OpenTimestamps é do
   mesmo elo; só então grava ancoras/AAAA/AAAA-MM-DD/;
4. troca a prova OpenTimestamps pendente pela completa, quando ela já foi ao Bitcoin.

Uma âncora publicada que mude ou suma do servidor, ou uma quebra na corrente, faz o programa parar com erro (saída 1)
sem gravar nada: é para isso que existe uma cópia fora do sistema. O conteúdo dos eventos nunca sai do servidor; a
corrente pública só tem número, hora e resumos.

Precisa de Python 3 (só a biblioteca padrão), do OpenSSL e de internet.

Uso:  python3 publicar_ancoras.py [--pasta ancoras] [--so-conferir] [--mensagem ARQUIVO] [--openssl CAMINHO]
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
import time
import urllib.error
import urllib.request
from pathlib import Path

SERVIDOR = "https://izssaqhftdnwyxwtmsjf.supabase.co/functions/v1/preservacao/publico"
OTS_MAGICA = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_BITCOIN = b"\x05\x88\x96\x0d\x73\xd7\x19\x01"
ELO_ZERO = "0" * 64
TRECHO_MAX = 4000  # o servidor aceita até 5.000 registros por pedido
DIAS_OTS = 60  # por quantos dias a prova OpenTimestamps pendente é procurada de novo


class Erro(Exception):
    pass


def baixar(url: str) -> bytes:
    ultimo: Exception | None = None
    for tentativa in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "juriscentral-ancoras/1"})
            with urllib.request.urlopen(req, timeout=90) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code < 500:
                raise
            ultimo = e
        except (urllib.error.URLError, TimeoutError) as e:
            ultimo = e
        time.sleep(5 * (tentativa + 1))
    raise Erro(f"não consegui baixar {url}: {ultimo}")


def baixar_json(url: str):
    return json.loads(baixar(url).decode("utf-8"))


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def achar_openssl(dado: str | None) -> str:
    for c in (dado, shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe",
              r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        if c and Path(c).exists():
            return c
    raise Erro("openssl não encontrado (use --openssl CAMINHO)")


def ler_publicadas(pasta: Path) -> dict[str, dict]:
    out = {}
    for f in sorted(pasta.glob("*/*/ancora.json")):
        a = json.loads(f.read_text(encoding="utf-8"))
        out[a["dia"]] = a
    return out


def refazer_corrente(servidor: str, ate: int) -> dict[int, str]:
    """Baixa o trecho 1..ate em pedaços e refaz cada elo. Devolve seq → elo."""
    elos: dict[int, str] = {}
    anterior = ELO_ZERO
    esperado = 1
    de = 1
    while de <= ate:
        fim = min(ate, de + TRECHO_MAX - 1)
        ev = baixar_json(f"{servidor}/trecho/{de}/{fim}").get("eventos") or []
        if len(ev) != fim - de + 1:
            raise Erro(f"a corrente pública veio com {len(ev)} registros no trecho {de}–{fim}")
        for e in ev:
            seq = int(e["seq"])
            if seq != esperado:
                raise Erro(f"a corrente pública pulou ou repetiu um número: veio o nº {seq}, esperado o {esperado}")
            esperado += 1
            if e["elo_anterior"] != anterior:
                raise Erro(f"nº {seq}: o elo anterior não é o elo do nº {seq - 1}")
            calc = sha256(f"{e['elo_anterior']}|{e['seq']}|{e['em']}|{e['hash_conteudo']}".encode("utf-8"))
            if calc != e["elo"]:
                raise Erro(f"nº {seq}: o elo não confere com o conteúdo (refeito: {calc[:16]}…)")
            elos[seq] = e["elo"]
            anterior = e["elo"]
        de = fim + 1
    return elos


def conferir_carimbo(openssl: str, elo: str, tsr: bytes, cadeia: bytes) -> str:
    tmp = Path(tempfile.mkdtemp(prefix="ancoras_"))
    try:
        (tmp / "c.tsr").write_bytes(tsr)
        (tmp / "c.pem").write_bytes(cadeia)
        r = subprocess.run([openssl, "ts", "-verify", "-digest", elo, "-in", str(tmp / "c.tsr"),
                            "-CAfile", str(tmp / "c.pem"), "-untrusted", str(tmp / "c.pem")],
                           capture_output=True, text=True)
        if r.returncode != 0 or "Verification: OK" not in r.stdout:
            raise Erro("o carimbo do tempo NÃO confere com o elo: "
                       + ((r.stdout + r.stderr).strip().splitlines() or ["?"])[-1][:160])
        info = subprocess.run([openssl, "ts", "-reply", "-in", str(tmp / "c.tsr"), "-text"],
                              capture_output=True, text=True).stdout
        m = re.search(r"^Time stamp:\s*(.+)$", info, re.M)
        return m.group(1).strip() if m else "?"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def digest_ots(ots: bytes) -> str:
    if not (ots.startswith(OTS_MAGICA) and len(ots) > len(OTS_MAGICA) + 34
            and ots[len(OTS_MAGICA)] == 1 and ots[len(OTS_MAGICA) + 1] == 0x08):
        return ""
    return ots[len(OTS_MAGICA) + 2:len(OTS_MAGICA) + 34].hex()


def pasta_do_dia(raiz: Path, dia: str) -> Path:
    return raiz / dia[:4] / dia


def gravar_json(f: Path, dados: dict):
    f.write_text(json.dumps(dados, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def principal(a) -> int:
    servidor = a.servidor.rstrip("/")
    raiz: Path = a.pasta
    openssl = achar_openssl(a.openssl)
    publicadas = ler_publicadas(raiz)
    lista = sorted(baixar_json(f"{servidor}/ancoras").get("ancoras") or [], key=lambda x: x["dia"])
    no_servidor = {x["dia"]: x for x in lista}
    mais_antiga = lista[0]["dia"] if lista else "9999-99-99"
    print(f"Servidor: {len(lista)} âncora(s); publicadas aqui: {len(publicadas)}")

    # 1. O que já foi publicado não muda nem some.
    for dia, p in sorted(publicadas.items()):
        s = no_servidor.get(dia)
        if not s:
            if dia >= mais_antiga:
                raise Erro(f"a âncora de {dia} (nº {p['seq']}) sumiu do servidor")
            continue  # fora da janela que o servidor lista (as últimas 400)
        if int(s["seq"]) != int(p["seq"]) or s["elo"] != p["elo"] or s["carimbo_em"] != p["carimbo_em"]:
            raise Erro(f"a âncora de {dia} mudou no servidor: publicada nº {p['seq']} elo {p['elo'][:16]}…, "
                       f"agora nº {s['seq']} elo {s['elo'][:16]}…")

    # 2. A corrente inteira, refeita desde o nº 1, passa por todas as âncoras.
    todas = {**{d: p for d, p in publicadas.items()}, **no_servidor}
    if not todas:
        print("Nenhuma âncora ainda.")
        return 0
    ponta = max(int(x["seq"]) for x in todas.values())
    elos = refazer_corrente(servidor, ponta)
    for dia, x in sorted(todas.items()):
        if elos.get(int(x["seq"])) != x["elo"]:
            raise Erro(f"a âncora de {dia} (nº {x['seq']}) não é um elo da corrente refeita")
    seqs = [int(todas[d]["seq"]) for d in sorted(todas)]
    if any(b < s for s, b in zip(seqs, seqs[1:])):
        raise Erro("as âncoras não seguem a ordem da corrente (um dia posterior aponta para um número menor)")
    print(f"Corrente refeita: nº 1 a {ponta}, sem quebra; as {len(todas)} âncora(s) são elos dela")

    # 3. Âncoras novas e 4. provas OpenTimestamps que já foram ao Bitcoin.
    novas, completas = [], []
    gravar: list[tuple[Path, bytes | dict]] = []
    for s in lista:
        dia, elo, seq = s["dia"], s["elo"], int(s["seq"])
        base = f"{servidor}/ancora/{dia}"
        p = publicadas.get(dia)
        if p is None:
            tsr = baixar(f"{base}/carimbo.tsr")
            cadeia = baixar(f"{base}/cadeia.pem")
            hora = conferir_carimbo(openssl, elo, tsr, cadeia)
            try:
                ots = baixar(f"{base}/prova.ots")
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    raise
                ots = None
            if ots is not None and digest_ots(ots) != elo:
                raise Erro(f"a prova OpenTimestamps de {dia} não é do elo da âncora")
            bitcoin = bool(ots and OTS_BITCOIN in ots)
            dados = {
                "dia": dia, "seq": seq, "elo": elo, "carimbo_em": s["carimbo_em"], "carimbo_hora": hora,
                "emissor": s.get("emissor"), "icp_brasil": bool(s.get("icp_brasil")),
                "ots": "bitcoin" if bitcoin else ("pendente" if ots else "sem prova"),
                "bitcoin_bloco": s.get("bitcoin_bloco") if bitcoin else None,
                "arquivos": {"carimbo.tsr": sha256(tsr), "cadeia.pem": sha256(cadeia),
                             **({"prova.ots": sha256(ots)} if ots else {})},
                "conferido": [
                    "carimbo RFC 3161 sobre o elo: OpenSSL 'Verification: OK'",
                    "prova OpenTimestamps do mesmo elo" if ots else "sem prova OpenTimestamps no servidor",
                    f"elo nº {seq} da corrente refeita desde o nº 1, sem quebra",
                ],
                "fonte": f"{servidor}/ancoras",
            }
            d = pasta_do_dia(raiz, dia)
            gravar += [(d / "carimbo.tsr", tsr), (d / "cadeia.pem", cadeia), (d / "ancora.json", dados)]
            if ots:
                gravar.append((d / "prova.ots", ots))
            novas.append(f"{dia} (nº {seq})")
            print(f"  nova: {dia} nº {seq} · carimbo {hora} · OpenTimestamps {dados['ots']}")
        elif p.get("ots") == "pendente" and s.get("ots_completo") and dia >= time.strftime(
                "%Y-%m-%d", time.gmtime(time.time() - DIAS_OTS * 86400)):
            ots = baixar(f"{base}/prova.ots")
            if digest_ots(ots) != elo:
                raise Erro(f"a prova OpenTimestamps completa de {dia} não é do elo da âncora")
            if OTS_BITCOIN not in ots:
                continue
            dados = {**p, "ots": "bitcoin", "bitcoin_bloco": s.get("bitcoin_bloco"),
                     "arquivos": {**p["arquivos"], "prova.ots": sha256(ots)}}
            d = pasta_do_dia(raiz, dia)
            gravar += [(d / "prova.ots", ots), (d / "ancora.json", dados)]
            completas.append(f"{dia} (bloco {s.get('bitcoin_bloco') or '?'})")
            print(f"  OpenTimestamps no Bitcoin: {dia} bloco {s.get('bitcoin_bloco')}")

    if not gravar:
        print("Nada novo para publicar.")
        return 0
    if a.so_conferir:
        print(f"(--so-conferir: {len(novas)} nova(s) e {len(completas)} prova(s) completa(s) NÃO gravadas)")
        return 0
    for f, conteudo in gravar:
        f.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(conteudo, dict):
            gravar_json(f, conteudo)
        else:
            f.write_bytes(conteudo)
    linhas = ["dia,seq,elo,carimbo_em,emissor,ots,bitcoin_bloco"]
    for dia, x in sorted(ler_publicadas(raiz).items()):
        linhas.append(f"{dia},{x['seq']},{x['elo']},{x['carimbo_em']},{(x.get('emissor') or '').replace(',', ' ')},"
                      f"{x['ots']},{x.get('bitcoin_bloco') or ''}")
    (raiz / "indice.csv").write_text("\n".join(linhas) + "\n", encoding="utf-8", newline="\n")
    if a.mensagem:
        partes = []
        if novas:
            partes.append(("Âncora de " if len(novas) == 1 else "Âncoras de ") + ", ".join(novas))
        if completas:
            partes.append("OpenTimestamps no Bitcoin: " + ", ".join(completas))
        corpo = (f"Conferido antes de gravar: corrente refeita do nº 1 ao {ponta} sem quebra; "
                 "carimbo RFC 3161 sobre o elo (OpenSSL); prova OpenTimestamps do mesmo elo.")
        Path(a.mensagem).write_text("; ".join(partes) + "\n\n" + corpo + "\n", encoding="utf-8", newline="\n")
    print(f"Gravado: {len(novas)} nova(s), {len(completas)} prova(s) completa(s)")
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass
    ap = argparse.ArgumentParser(description="Publica e confere as âncoras diárias da Preservação de Provas")
    ap.add_argument("--pasta", type=Path, default=Path("ancoras"), help="onde ficam as âncoras (padrão: ancoras)")
    ap.add_argument("--so-conferir", action="store_true", help="só confere; não grava nada")
    ap.add_argument("--mensagem", help="arquivo onde escrever a mensagem do commit")
    ap.add_argument("--openssl", help="caminho do openssl, se não estiver no PATH")
    ap.add_argument("--servidor", default=SERVIDOR, help="endereço da API pública (padrão: a oficial)")
    args = ap.parse_args()
    try:
        sys.exit(principal(args))
    except Erro as e:
        print(f"\nERRO: {e}")
        sys.exit(1)
