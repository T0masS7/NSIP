# Fase 2 — Suricata (IDS Estático)

## Objetivo

Suricata é um motor de deteção de intrusões (IDS) baseado em regras — a camada estática do NSIP. Complementa o trabalho da Fase 1: enquanto o detetor de port scan em Python era uma implementação artesanal para compreender os conceitos de rede, o Suricata é uma ferramenta profissional, usada em produção, com entendimento nativo de dezenas de protocolos de aplicação.

Foi instalado no `ubuntu-server-nsip`, correndo como serviço (`systemctl`), a monitorizar a interface `enp0s3` (a rede LAN do lab).

---

## Instalação e correção de configuração

```bash
sudo apt update
sudo apt install suricata -y
```

Após a instalação, o serviço falhava ao arrancar:

```
Failure when trying to get MTU via ioctl for 'eth0': No such device
```

**Causa:** a configuração por defeito do Suricata (`/etc/suricata/suricata.yaml`) assume uma interface chamada `eth0` — nome comum noutras distribuições, mas que não corresponde à convenção usada nesta VM (`enp0s3`, `enp0s8`). Este é um problema típico de administração de sistemas: configurações genéricas raramente funcionam sem adaptação ao ambiente específico.

**Correção:** localizada a secção `af-packet` no `suricata.yaml`, e alterada a interface:

```yaml
af-packet:
  - interface: enp0s3 # anteriormente: eth0
```

Após reiniciar o serviço (`sudo systemctl restart suricata`), o estado passou a `active (running)`, e o `eve.json` (log de eventos, formato JSON) começou a mostrar tráfego capturado e reconhecido nativamente — incluindo consultas DNS e pedidos HTTP, com campos como hostname e método HTTP extraídos automaticamente, sem qualquer configuração extra.

---

## Sintaxe de regras

Uma regra Suricata segue a estrutura:

```
ACTION PROTOCOL SRC_IP SRC_PORT -> DST_IP DST_PORT (OPTIONS)
```

- **ACTION** — o que fazer perante uma correspondência (`alert` para apenas notificar, modo IDS)
- **PROTOCOL** — tipo de tráfego (`tcp`, `udp`, `icmp`, etc.)
- **SRC/DST** — origem e destino (IP e porta; `any` para qualquer valor)
- **OPTIONS** — entre parênteses: mensagem (`msg`), identificador único (`sid`), revisão (`rev`), entre outras

### Primeira regra customizada

Objetivo: alertar sobre tentativas de ligação à porta 22 (SSH).

```
alert tcp any any -> any 22 (msg:"Tentaram aceder por ssh"; sid:1000001; rev:1;)
```

Guardada em `/etc/suricata/rules/local.rules` — um ficheiro dedicado a regras customizadas, separado das regras oficiais que possam vir a ser instaladas mais tarde (ex: Emerging Threats).

Para o Suricata carregar este ficheiro, foi necessário adicioná-lo à lista `rule-files` no `suricata.yaml`:

```yaml
rule-files:
  - suricata.rules
  - local.rules
```

Confirmação de carregamento bem-sucedido no `eve.json`:

```json
"detect":{"engines":[{"id":0,"rules_loaded":1,"rules_failed":0}]}
```

### Teste da regra

Testada com uma ligação SSH real a partir do Kali Linux (`192.168.1.101`) para o Ubuntu Server (`192.168.1.100`). O alerta apareceu corretamente no `eve.json`:

```json
{
  "event_type": "alert",
  "src_ip": "192.168.1.101",
  "dest_ip": "192.168.1.100",
  "dest_port": 22,
  "alert": {
    "signature_id": 1000001,
    "signature": "Tentaram aceder por ssh",
    "severity": 3
  }
}
```

O Suricata também reconheceu automaticamente a sessão como SSH, extraindo as versões de protocolo do cliente e servidor, sem qualquer regra adicional para isso.

---

## Regra de deteção de port scan

### Primeira tentativa — threshold simples

```
alert tcp any any -> any any (msg:"Possível port scan detetado"; threshold:type limit, track by_src, count 10, seconds 10; sid:1000002; rev:1;)
```

O Suricata suporta a opção `threshold`, equivalente ao `if contagem > limite` do detetor em Python: só gera alerta quando uma condição se repete um determinado número de vezes (`count`) dentro de uma janela de tempo (`seconds`), agrupada por critério (`track by_src` — por IP de origem).

**Limitação identificada:** esta regra tem o mesmo problema de granularidade já encontrado na primeira versão do detetor em Python (Fase 1) — conta qualquer ligação TCP por IP de origem, sem distinguir "muitas portas diferentes no mesmo destino" de "várias ligações normais espalhadas por vários destinos". Confirma que esta limitação não é exclusiva de uma implementação artesanal: é uma característica comum a regras baseadas em threshold simples, mesmo em ferramentas profissionais.

### Versão refinada — pacotes SYN e tracking por par

Um port scan típico (ex: SYN scan do `nmap`, o modo por defeito) não completa o handshake TCP — envia apenas o pacote **SYN** inicial e nunca chega a enviar o **ACK** final, mesmo que a porta esteja aberta (SYN-ACK recebido). Isto distingue-o de tráfego normal, onde a esmagadora maioria das ligações se completa.

```
alert tcp any any -> any any (msg:"Possível port scan detetado"; flags:S; threshold:type limit, track by_both, count 10, seconds 10; sid:1000002; rev:1;)
```

Alterações em relação à primeira versão:

- `flags:S` — reage apenas a pacotes com a flag SYN ativa (isolada), sinal mais específico de reconhecimento de rede do que qualquer tráfego TCP
- `track by_both` — agrupa a contagem pelo par origem+destino (em vez de só origem), evitando confundir "muitos destinos diferentes" com "um único alvo sob varrimento"

### Teste com nmap (Kali Linux)

```
nmap 192.168.1.100
```

**Resultado:** múltiplos alertas gerados, um por porta testada, todos com o par de origem/destino correto:

```json
{"event_type":"alert","src_ip":"192.168.1.101","dest_ip":"192.168.1.100","dest_port":5900,"alert":{"signature_id":1000002,"signature":"Possível port scan detetado"}}
{"event_type":"alert","src_ip":"192.168.1.101","dest_ip":"192.168.1.100","dest_port":135,...}
{"event_type":"alert","src_ip":"192.168.1.101","dest_ip":"192.168.1.100","dest_port":80,...}
```

As estatísticas da sessão confirmam a assinatura técnica de um scan: **1000 pacotes SYN enviados, apenas 1 SYN-ACK recebido (porta aberta), e 1000 RST** (a esmagadora maioria das portas, fechadas, respondeu com reset). O `threshold:type limit` gerou alertas em rajadas correspondentes à atividade real, sem inundar o log com um evento por cada um dos milhares de pacotes.

### Limitação remanescente

Mesmo com `flags:S` e `track by_both`, a regra ainda não distingue explicitamente entre "muitas portas diferentes" e "muitos pacotes SYN repetidos à mesma porta" (o que seria antes uma tentativa de SYN flood / negação de serviço do que reconhecimento de rede). Esta distinção fica documentada como possível refinamento futuro, não é crítica para o objetivo atual (identificar comportamento de varrimento de portas).
