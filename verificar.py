"""Verificador aberto do pacote da JurisCentral IA – Preservação de Provas (fase 1). Roda sem o sistema e sem
internet: só Python 3 (biblioteca padrão) e o OpenSSL.

Confere:
  1. cada arquivo da captura contra o manifesto (SHA-256, SHA-512 e tamanho);
  2. os carimbos do tempo RFC 3161 do manifesto e do relatório, com o openssl, contra a cadeia da carimbadora;
  3. a prova OpenTimestamps do manifesto (que é deste manifesto; se já tem atestação no Bitcoin);
  4. o trecho da custódia: cada elo = SHA-256(elo anterior | número | hora | hash do conteúdo), sem buraco;
  5. que a custódia registra o hash de cada arquivo, do manifesto, dos carimbos, do registro da AWS e do relatório;
  6. o selo: relatório, manifesto, carimbo do relatório e ponta da custódia;
  7. o registro da AWS (CloudTrail): é o registrado, é da máquina da captura, mostra a destruição e as chamadas vigiadas
     (na M4, arquivo enviado pelo solicitante, não há máquina de captura: confere-se o recebimento na custódia).

Uso:  python3 verificar.py PACOTE.zip|PASTA [--openssl CAMINHO] [--cadeia CADEIA.pem]

--cadeia: use a cadeia baixada do site da própria carimbadora em vez da que vem no pacote (independência total).
O trecho da custódia se confere por dentro; que ele é o do sistema se confirma na âncora diária publicada e em
https://verificar.juriscentral.ia.br (o elo da ponta tem de ser o mesmo).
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
import zipfile
from pathlib import Path, PurePosixPath

OTS_MAGICA = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_BITCOIN = b"\x05\x88\x96\x0d\x73\xd7\x19\x01"
OTS_PENDENTE = b"\x83\xdf\xe3\x0d\x2e\xf9\x0c\x8e"
DO_PACOTE = {"selo.json", "custodia.json", "carimbadoras.json", "verificar.py", "LEIA-ME.txt"}
VIGIADAS_PADRAO = 9


def caminho(a: dict) -> str:
    """Onde o arquivo do manifesto está no pacote: a M1 lista só o nome (tudo em captura/); a M4 dá o caminho."""
    return a.get("caminho") or f"captura/{a['nome']}"


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def hashes(caminho: Path) -> dict:
    h2, h5, n = hashlib.sha256(), hashlib.sha512(), 0
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            h2.update(bloco)
            h5.update(bloco)
            n += len(bloco)
    return {"sha256": h2.hexdigest(), "sha512": h5.hexdigest(), "tamanho": n}


class Placar:
    def __init__(self):
        self.falhas = 0

    def titulo(self, texto: str):
        print(f"\n{texto}")

    def item(self, ok: bool, texto: str):
        print(f"  {'OK  ' if ok else 'ERRO'}  {texto}")
        self.falhas += not ok

    def nota(self, texto: str):
        print(f"        {texto}")


def achar_openssl(dado: str | None) -> str | None:
    if dado:
        return dado
    for c in (shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe",
              r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        if c and Path(c).exists():
            return c
    return None


def ler_carimbo(openssl: str, tsr: Path) -> dict:
    r = subprocess.run([openssl, "ts", "-reply", "-in", str(tsr), "-text"], capture_output=True, text=True)
    out = r.stdout
    def campo(nome):
        m = re.search(rf"^{nome}:\s*(.+)$", out, re.M)
        return m.group(1).strip() if m else ""
    imprint = re.search(r"Message data:\s*\n((?:\s+[0-9a-f]{4} - .+\n)+)", out)
    hexa = ""
    if imprint:
        for linha in imprint.group(1).splitlines():
            partes = linha.split(" - ", 1)[1] if " - " in linha else ""
            hexa += "".join(re.findall(r"\b[0-9a-f]{2}\b", partes.split("   ")[0]))
    return {"quando": campo("Time stamp"), "serie": campo("Serial number"), "politica": campo("Policy OID"),
            "tsa": campo("TSA"), "imprint": hexa[:64]}


def conferir_carimbo(p: Placar, openssl: str | None, dados: Path, tsr: Path, cadeias: list[Path], rotulo: str):
    if not tsr.exists():
        p.item(False, f"{rotulo}: carimbo ausente ({tsr.name})")
        return
    if not openssl:
        p.item(False, f"{rotulo}: openssl não encontrado – o carimbo não foi conferido (use --openssl)")
        return
    info = ler_carimbo(openssl, tsr)
    p.item(info["imprint"] == hashes(dados)["sha256"],
           f"{rotulo}: o carimbo é deste arquivo" if info["imprint"] == hashes(dados)["sha256"]
           else f"{rotulo}: o carimbo NÃO é deste arquivo (hash carimbado {info['imprint'][:16]}…)")
    erros = []
    for cadeia in cadeias:
        r = subprocess.run([openssl, "ts", "-verify", "-data", str(dados), "-in", str(tsr), "-CAfile", str(cadeia),
                            "-untrusted", str(cadeia)], capture_output=True, text=True)
        if r.returncode == 0 and "Verification: OK" in r.stdout:
            raiz = cadeia.read_bytes()
            p.item(True, f"{rotulo}: assinatura válida – {info['quando']}")
            nome = re.search(r"CN\s*=\s*([^/,]+)", info["tsa"])
            p.nota(f"carimbadora: {nome.group(1).strip() if nome else (info['tsa'] or '?')} · série {info['serie']} · política {info['politica']}")
            p.nota(f"cadeia usada: {cadeia.name} (SHA-256 do arquivo {sha256(raiz)[:16]}…)")
            return
        erros.append((r.stdout + r.stderr).strip().splitlines()[-1:] or ["?"])
    p.item(False, f"{rotulo}: assinatura NÃO confere com nenhuma cadeia ({erros[-1][0][:120] if erros else 'sem cadeia'})")


def conferir_ots(p: Placar, dados: Path, ots: Path):
    if not ots.exists():
        p.nota("sem prova OpenTimestamps (é reforço; o carimbo RFC 3161 é o que vale)")
        return
    b = ots.read_bytes()
    ok = b.startswith(OTS_MAGICA) and b[len(OTS_MAGICA)] == 1 and b[len(OTS_MAGICA) + 1] == 0x08
    digest = b[len(OTS_MAGICA) + 2:len(OTS_MAGICA) + 34].hex() if ok else ""
    p.item(ok and digest == hashes(dados)["sha256"],
           "OpenTimestamps: a prova é deste manifesto" if ok and digest == hashes(dados)["sha256"]
           else "OpenTimestamps: a prova NÃO é deste manifesto ou está corrompida")
    if OTS_BITCOIN in b:
        p.nota("já tem atestação no Bitcoin: confira o bloco com 'ots verify' ou em opentimestamps.org")
    elif OTS_PENDENTE in b:
        p.nota("ainda pendente nos calendários (completa-se em horas; 'ots upgrade' atualiza)")


def conferir_custodia(p: Placar, trecho: dict) -> list[dict]:
    eventos = trecho.get("eventos") or []
    problemas, anterior = [], None
    for ev in eventos:
        if ev.get("conteudo") is not None and sha256(ev["conteudo"].encode("utf-8")) != ev["hash_conteudo"]:
            problemas.append(f"nº {ev['seq']}: conteúdo não bate com o hash")
        elo = sha256(f"{ev['elo_anterior']}|{ev['seq']}|{ev['em']}|{ev['hash_conteudo']}".encode("utf-8"))
        if elo != ev["elo"]:
            problemas.append(f"nº {ev['seq']}: elo não confere")
        if anterior is not None:
            if ev["seq"] != anterior["seq"] + 1:
                problemas.append(f"buraco entre nº {anterior['seq']} e nº {ev['seq']}")
            if ev["elo_anterior"] != anterior["elo"]:
                problemas.append(f"nº {ev['seq']}: não aponta para o elo do nº {anterior['seq']}")
        anterior = ev
    p.item(bool(eventos) and not problemas,
           f"trecho íntegro: nº {eventos[0]['seq']} a nº {eventos[-1]['seq']} ({len(eventos)} registros)" if eventos and not problemas
           else "trecho da custódia com problema: " + "; ".join(problemas[:5]) if problemas else "trecho da custódia vazio")
    return [{**ev, "c": json.loads(ev["conteudo"])} for ev in eventos if ev.get("conteudo")]


def verificar(alvo: Path, openssl: str | None, cadeia_externa: Path | None) -> int:
    tmp = None
    if alvo.is_file() and alvo.suffix.lower() == ".zip":
        tmp = Path(tempfile.mkdtemp(prefix="verifica_"))
        with zipfile.ZipFile(alvo) as z:
            for nome in z.namelist():   # nada fora da pasta
                if nome.startswith("/") or ".." in PurePosixPath(nome).parts:
                    raise SystemExit(f"nome inválido no zip: {nome}")
            z.extractall(tmp)
        pasta = tmp
    else:
        pasta = alvo
    try:
        return _verificar(pasta, openssl, cadeia_externa)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def _verificar(pasta: Path, openssl: str | None, cadeia_externa: Path | None) -> int:
    p = Placar()
    man_b = (pasta / "manifesto.json").read_bytes()
    m = json.loads(man_b)
    sha_man = sha256(man_b)
    selo = json.loads((pasta / "selo.json").read_text(encoding="utf-8"))
    print(f"{m['codigo']} – {m['modalidade']}")
    print(f"Manifesto SHA-256 {sha_man}")
    sha_rel = hashes(pasta / "relatorio.pdf")["sha256"] if (pasta / "relatorio.pdf").exists() else None

    m4 = m.get("modalidade") == "M4"
    p.titulo("1. " + ("Arquivo enviado e o que se leu dele" if m4 else "Arquivos da captura") + " (contra o manifesto)")
    for a in m["arquivos"]:
        nome = caminho(a)
        f = pasta / nome
        if PurePosixPath(nome).is_absolute() or ".." in PurePosixPath(nome).parts or not f.exists():
            p.item(False, f"{nome}: AUSENTE")
            continue
        h = hashes(f)
        ok = h["sha256"] == a["sha256"] and h["sha512"] == a["sha512"] and h["tamanho"] == a["tamanho"]
        p.item(ok, f"{nome}: SHA-256 e SHA-512 conferem" if ok
               else f"{nome}: ALTERADO (SHA-256 agora {h['sha256'][:16]}…)")

    p.titulo("2. Carimbos do tempo (RFC 3161)")
    if cadeia_externa:
        cadeias = [cadeia_externa]
    else:
        cadeias = sorted((pasta / "carimbadoras").glob("*.pem"))
    conferir_carimbo(p, openssl, pasta / "manifesto.json", pasta / "carimbos" / "manifesto.tsr", cadeias, "manifesto")
    if sha_rel:
        conferir_carimbo(p, openssl, pasta / "relatorio.pdf", pasta / "carimbos" / "relatorio.tsr", cadeias, "relatório")
    else:
        p.item(False, "relatório: relatorio.pdf AUSENTE")

    p.titulo("3. OpenTimestamps (Bitcoin)")
    conferir_ots(p, pasta / "manifesto.json", pasta / "carimbos" / "manifesto.ots")

    p.titulo("4. Trecho da custódia")
    trecho = json.loads((pasta / "custodia.json").read_text(encoding="utf-8"))
    eventos = conferir_custodia(p, trecho)
    ultimo = (trecho.get("eventos") or [{}])[-1]
    pedido = next((ev for ev in eventos if ev["c"]["evento"] == "pedido.criado"
                   and ev["c"]["dados"].get("codigo") == m["codigo"]), None)
    p.item(bool(pedido), "o trecho começa no pedido deste código" if pedido else "o pedido deste código NÃO está no trecho")
    caso = [ev for ev in eventos if pedido and ev["c"].get("preservacao") == pedido["c"]["preservacao"]]

    def ultimo_de(evento: str, **filtro) -> dict | None:
        achados = [ev for ev in caso if ev["c"]["evento"] == evento
                   and all(ev["c"]["dados"].get(k) == v for k, v in filtro.items())]
        return achados[-1] if achados else None

    p.titulo("5. A custódia registra cada arquivo")
    enviados = {caminho(a) for a in m["arquivos"] if a.get("papel") == "enviado"}
    registrados = [caminho(a) for a in m["arquivos"]] + ["manifesto.json"] + (["relatorio.pdf"] if sha_rel else [])
    for nome in registrados:
        # O arquivo enviado (M4) entra na custódia no recebimento, anotado pela edge depois de o S3 conferir o SHA-256.
        ev = ultimo_de("arquivo.recebido" if nome in enviados else "arquivo.registrado", nome=nome)
        f = pasta / nome
        ok = bool(ev) and f.exists() and ev["c"]["dados"]["sha256"] == hashes(f)["sha256"]
        rotulo = "recebido" if nome in enviados else "registrado"
        p.item(ok, f"{nome}: {rotulo} no nº {ev['seq']}" if ok else f"{nome}: AUSENTE da custódia ou com outro hash")
    if m4:
        conf = ultimo_de("emissao.arquivo_conferido")
        env = m.get("enviado") or {}
        ok = bool(conf) and conf["c"]["dados"].get("sha256") == env.get("sha256") and conf["c"]["dados"].get("sha512") == env.get("sha512")
        p.item(ok, f"a emissora recalculou o arquivo enviado no nº {conf['seq']} e bate com o manifesto" if ok
               else "o recálculo do arquivo enviado NÃO está na custódia ou não bate com o manifesto")
    gerado = ultimo_de("emissao.manifesto_gerado" if m4 else "captura.manifesto_gerado")
    onde = "na máquina emissora" if m4 else "na máquina de captura"
    p.item(bool(gerado) and gerado["c"]["dados"].get("sha256") == sha_man,
           f"manifesto gerado {onde} é este" if gerado and gerado["c"]["dados"].get("sha256") == sha_man
           else f"o manifesto gerado {onde} NÃO é este")
    carimbo = ultimo_de("carimbo.manifesto")
    cd = carimbo["c"]["dados"] if carimbo else {}
    ok = bool(carimbo) and cd.get("manifesto_sha256") == sha_man and (pasta / "carimbos/manifesto.tsr").exists() \
        and cd.get("tsr_sha256") == hashes(pasta / "carimbos/manifesto.tsr")["sha256"]
    p.item(ok, f"carimbo do manifesto registrado no nº {carimbo['seq']} ({cd.get('emissor')})" if ok
           else "carimbo do manifesto AUSENTE da custódia ou diferente")
    if cd.get("ots_sha256") and (pasta / "carimbos/manifesto.ots").exists():
        p.item(cd["ots_sha256"] == hashes(pasta / "carimbos/manifesto.ots")["sha256"],
               "prova OpenTimestamps é a registrada (no envio aos calendários)" if cd["ots_sha256"] == hashes(pasta / "carimbos/manifesto.ots")["sha256"]
               else "prova OpenTimestamps diferente da registrada (normal só se foi atualizada com 'ots upgrade')")
    selado = ultimo_de("relatorio.selado")
    sd = selado["c"]["dados"] if selado else {}
    ok = bool(selado) and sd.get("relatorio_sha256") == sha_rel and sd.get("manifesto_sha256") == sha_man \
        and (pasta / "carimbos/relatorio.tsr").exists() and sd.get("tsr_sha256") == hashes(pasta / "carimbos/relatorio.tsr")["sha256"]
    p.item(ok, f"relatório selado no nº {selado['seq']}" if ok else "o selo do relatório NÃO está na custódia ou é de outro arquivo")
    conferidos = ultimo_de("emissao.dados_conferidos")
    if conferidos:
        p.nota(f"a emissora conferiu os arquivos no nº {conferidos['seq']} (posição impressa no relatório)")

    p.titulo("6. Selo")
    p.item(selo.get("codigo") == m["codigo"], "selo deste código")
    p.item(selo.get("manifesto_sha256") == sha_man, "selo aponta para este manifesto")
    p.item(selo.get("relatorio_sha256") == sha_rel,
           "relatório PDF é o selado" if selo.get("relatorio_sha256") == sha_rel else "relatório PDF ALTERADO depois do selo")
    cr = selo.get("carimbo_relatorio") or {}
    p.item((pasta / "carimbos/relatorio.tsr").exists() and cr.get("tsr_sha256") == hashes(pasta / "carimbos/relatorio.tsr")["sha256"],
           "carimbo do relatório é o do selo")
    cus = selo.get("custodia") or {}
    p.item(cus.get("seq") == ultimo.get("seq") and cus.get("elo") == ultimo.get("elo"),
           f"o trecho termina na ponta selada (nº {cus.get('seq')}, elo {str(cus.get('elo'))[:16]}…)"
           if cus.get("seq") == ultimo.get("seq") and cus.get("elo") == ultimo.get("elo") else "o trecho NÃO termina na ponta do selo")

    p.titulo("7. Registro da AWS (CloudTrail)")
    arq = pasta / "registro_aws.json"
    reg = ultimo_de("registro_aws.coletado")
    if m4 and not arq.exists():
        p.nota("M4: não houve máquina de captura (o arquivo veio do solicitante); o recebimento está conferido no item 5")
    elif not arq.exists():
        p.item(False, "registro_aws.json AUSENTE")
    else:
        ok = bool(reg) and reg["c"]["dados"].get("sha256") == hashes(arq)["sha256"]
        p.item(ok, f"é o registrado na custódia (nº {reg['seq']})" if ok else "registro da AWS ALTERADO ou fora da custódia")
        r = json.loads(arq.read_text(encoding="utf-8"))
        inst = (m.get("ambiente", {}).get("maquina") or {}).get("instancia")
        p.item(r.get("instancia") == inst, f"é da máquina da captura ({inst})")
        nomes = [x.get("EventName") for x in r.get("eventos", [])]
        p.item("TerminateInstances" in nomes, "a AWS registrou a destruição da máquina" if "TerminateInstances" in nomes
               else "a destruição da máquina NÃO aparece no registro")
        vig = r.get("vigiados")
        if vig is None:
            p.nota("chamadas vigiadas na conta: não consultadas neste registro")
        elif vig.get("encontrados"):
            p.item(False, "chamadas vigiadas na conta durante a captura: "
                   + ", ".join(sorted({x.get('EventName', '?') for x in vig['encontrados']})))
        else:
            p.item(True, f"nenhuma das {len(vig.get('chamadas', [])) or VIGIADAS_PADRAO} chamadas vigiadas na conta "
                         "(cópia da máquina ou do disco, acesso remoto)")

    p.titulo("8. O que mais há no pacote")
    conhecidos = set(registrados) | DO_PACOTE | {"carimbos/manifesto.tsr", "carimbos/manifesto.ots",
                                                 "carimbos/relatorio.tsr", "registro_aws.json"}
    extras = sorted(f.relative_to(pasta).as_posix() for f in pasta.rglob("*") if f.is_file()
                    and f.relative_to(pasta).as_posix() not in conhecidos
                    and not f.relative_to(pasta).as_posix().startswith("carimbadoras/"))
    p.item(not extras, "nenhum arquivo estranho" if not extras else "arquivos que não são do pacote: " + ", ".join(extras[:8]))
    if (pasta / "relatorio.pdf").exists():
        b = (pasta / "relatorio.pdf").read_bytes()
        pdfa = re.search(rb"pdfaid:part(?:>|=['\"])\s*2", b) and b"/GTS_PDFA1" in b
        p.nota("relatório marcado como PDF/A-2" if pdfa else "relatório sem a marca PDF/A-2")

    print(f"\n{'PACOTE ÍNTEGRO' if p.falhas == 0 else f'{p.falhas} PROBLEMA(S) ENCONTRADO(S)'}")
    if p.falhas == 0:
        print("Confira também a ponta da custódia (elo acima) em https://verificar.juriscentral.ia.br ou na âncora diária.")
    return 0 if p.falhas == 0 else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass
    ap = argparse.ArgumentParser(description="Verificador do pacote da JurisCentral IA – Preservação de Provas")
    ap.add_argument("alvo", type=Path, help="o pacote .zip ou a pasta extraída")
    ap.add_argument("--openssl", help="caminho do openssl, se não estiver no PATH")
    ap.add_argument("--cadeia", type=Path, help="cadeia PEM da carimbadora, baixada do site dela")
    a = ap.parse_args()
    sys.exit(verificar(a.alvo, achar_openssl(a.openssl), a.cadeia))
