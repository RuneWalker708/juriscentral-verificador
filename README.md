# JurisCentral – Verificador de Provas

Os dois programas que conferem, por conta própria, um pacote da **Preservação de Provas** da JurisCentral IA. Estão
publicados para que qualquer pessoa – juízo, perito, parte contrária – possa ler o código e rodá-lo sem depender da
JurisCentral.

| Arquivo | O que faz | Internet |
|---|---|---|
| `verificar.py` | O mesmo que vem dentro de cada pacote. Confere cada arquivo contra o manifesto (SHA-256, SHA-512 e tamanho), os carimbos do tempo RFC 3161 com o OpenSSL, a prova OpenTimestamps, o trecho da cadeia de custódia, o selo e o registro da AWS (CloudTrail). No arquivo enviado pelo solicitante, confere também o arquivo e os metadados lidos dele; no e-mail, refaz a conferência das assinaturas DKIM com as respostas do DNS guardadas no pacote. | Não |
| `ancora.py` | Liga o selo do pacote à âncora diária publicada: baixa os elos entre o selo e a âncora, recalcula cada um e confere o carimbo do tempo e a prova OpenTimestamps da âncora. | Sim |
| `publicar_ancoras.py` | Copia para a pasta `ancoras/` deste repositório cada âncora diária, depois de refazer a corrente inteira e conferir o carimbo e a prova; acusa uma âncora já publicada que mude ou suma do sistema. | Sim |

Os dois usam só a biblioteca padrão do Python 3 e o OpenSSL. No Windows, o OpenSSL que vem com o Git serve; se ele
não estiver no PATH, use `--openssl CAMINHO`.

## Como usar

```
python3 verificar.py PRV-2026-000123.zip      # ou a pasta extraída: python3 verificar.py .
python3 ancora.py PRV-2026-000123.zip
```

- `verificar.py` termina com **PACOTE ÍNTEGRO** (saída 0) ou aponta cada erro (saída 1). Uma alteração de um único
  byte em qualquer arquivo é acusada.
- `ancora.py` termina com **LIGADO À ÂNCORA** (saída 0), aponta o problema (saída 1) ou avisa que a âncora do dia
  ainda não saiu (saída 2; ela sai às 23h55, horário de Fortaleza).
- Com `--cadeia CADEIA.pem`, os dois conferem o carimbo do tempo contra a cadeia baixada do site da própria
  carimbadora, em vez da que vem no pacote ou no verificador público.

## O verificar.py do pacote é este?

Compare o SHA-256 do `verificar.py` que veio no pacote (`sha256sum verificar.py`, ou `certutil -hashfile
verificar.py SHA256` no Windows) com a tabela. Cada versão nova entra aqui, e o histórico do repositório mostra o que
mudou.

| Versão | SHA-256 do `verificar.py` |
|---|---|
| 1 (dezembro de 2026, fase de testes) | `1ca4e96cd7a4c585722792f2815ec597d58cdc7bc764a3d1d3b2df203afb26f2` |
| 2 (dezembro de 2026, também confere o arquivo enviado pelo solicitante) | `15838eb0de6e3bb3f975d9c617804b7084e315301132b0e4e5e541d9bb33b6b1` |
| 3 (dezembro de 2026, também refaz sem internet a conferência DKIM do e-mail) | `782365fc4d52683f8af75320f37b00f78bf14482246c5ee4d7988e46b148c00e` |
| 4 (dezembro de 2026, separa "corpo não confere": cabeçalhos assinados conferem, corpo recriado ou alterado) | `648e720bf082d866f8e03255722e550f8e0f127fc56dc653be882053d650b346` |
| 5 (dezembro de 2026, registro da AWS: cada chamada vigiada se classifica pelo alvo – só a que atinge a máquina da captura ou o disco dela é problema; vigia também parada da máquina e troca de disco) | `ab458aa0119fdd78e7a3cafa019e5717e456185dfcc6000768eee10b7565632a` |

## Âncoras diárias

Todo dia às 23h55 (horário de Fortaleza), a ponta da cadeia de custódia do sistema recebe um carimbo do tempo
RFC 3161 e uma prova OpenTimestamps, que vai ao Bitcoin em algumas horas. A pasta `ancoras/` guarda uma cópia de cada
âncora fora do sistema, como testemunha independente:

| Arquivo | O que é |
|---|---|
| `ancoras/AAAA/AAAA-MM-DD/ancora.json` | Número e elo da ponta, hora do carimbo, carimbadora e o que foi conferido antes de gravar |
| `ancoras/AAAA/AAAA-MM-DD/carimbo.tsr` | Carimbo do tempo RFC 3161 sobre o elo |
| `ancoras/AAAA/AAAA-MM-DD/cadeia.pem` | Cadeia da carimbadora |
| `ancoras/AAAA/AAAA-MM-DD/prova.ots` | Prova OpenTimestamps do elo; a pendente é trocada pela completa quando vai ao Bitcoin, e o histórico guarda as duas |
| `ancoras/indice.csv` | Uma linha por âncora |

Quem grava é o GitHub Actions deste repositório (`.github/workflows/ancoras.yml`), às 00h25 e às 12h25 de Fortaleza.
Antes de gravar uma âncora nova, o `publicar_ancoras.py` refaz pelo verificador público a corrente inteira, desde o
nº 1, e confere o carimbo e a prova. Se uma âncora já publicada aqui mudar ou sumir do sistema, ou se a corrente
quebrar, a rotina para com erro e não grava nada. O histórico de commits mostra quando cada âncora foi publicada.

Para auditar por conta própria, num clone deste repositório:

```
python3 publicar_ancoras.py --so-conferir
```

Quando tudo confere, termina com "Nada novo para publicar" (ou lista as âncoras que ainda não foram copiadas); quando
algo publicado aqui não bate mais com o sistema, termina com **ERRO** (saída 1). Para conferir uma âncora à mão:

```
openssl ts -verify -digest ELO -in carimbo.tsr -CAfile cadeia.pem -untrusted cadeia.pem
ots verify -d ELO prova.ots
```

## Mais

- Verificador público: https://verificar.juriscentral.ia.br
- Âncoras diárias: https://verificar.juriscentral.ia.br/ancoras
- Metodologia (o que o relatório prova e o que não prova): https://verificar.juriscentral.ia.br/metodologia
