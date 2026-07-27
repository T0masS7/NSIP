# Fase 1 — Exploração com Scapy

## Objetivo

Scapy é uma biblioteca Python para construir, capturar e analisar pacotes de rede diretamente, ao nível dos protocolos (Ethernet, IP, TCP, etc.), sem a abstração normal do sistema operativo. É a base do módulo de captura de tráfego do NSIP.

Todos os scripts abaixo foram corridos no `ubuntu-server-nsip`, dentro de um ambiente virtual Python (`nsip-env`), com privilégios elevados (`sudo`) — necessários porque a captura de pacotes em modo promíscuo exige acesso direto à interface de rede.

---

## 1. Captura básica

Primeira experiência: capturar 10 pacotes e imprimir o resumo automático que o Scapy gera para cada um.

```python
from scapy.all import sniff

pacotes = sniff(count=10)
for item in pacotes:
    print(item)
```

**Output real** (gerado durante `ping -c 5 8.8.8.8`):

```
Ether / IP / ICMP 192.168.1.100 > 8.8.8.8 echo-request 0 / Raw
Ether / IP / ICMP 8.8.8.8 > 192.168.1.100 echo-reply 0 / Raw
Ether / IP / ICMP 192.168.1.100 > 8.8.8.8 echo-request 0 / Raw
Ether / IP / ICMP 8.8.8.8 > 192.168.1.100 echo-reply 0 / Raw
Ether / IP / ICMP 192.168.1.100 > 8.8.8.8 echo-request 0 / Raw
Ether / IP / ICMP 8.8.8.8 > 192.168.1.100 echo-reply 0 / Raw
Ether / IP / ICMP 192.168.1.100 > 8.8.8.8 echo-request 0 / Raw
Ether / IP / ICMP 8.8.8.8 > 192.168.1.100 echo-reply 0 / Raw
Ether / IP / ICMP 192.168.1.100 > 8.8.8.8 echo-request 0 / Raw
Ether / IP / ICMP 8.8.8.8 > 192.168.1.100 echo-reply 0 / Raw
```

**Observações:** cada linha mostra as camadas do pacote (Ethernet / IP / protocolo), seguidas de um resumo. O padrão `echo-request` / `echo-reply` alternado corresponde exatamente ao que o comando `ping` faz por baixo: envia um pedido ICMP e espera pela resposta.

---

## 2. Extrair IP de origem e destino

Em vez do resumo completo, aceder diretamente aos campos da camada IP.

```python
from scapy.all import sniff, IP

pacotes = sniff(count=10)
for item in pacotes:
    print(f"Origem: {item[IP].src} Destino: {item[IP].dst}")
```

**Output real:**

```
Origem: 192.168.1.100 Destino: 8.8.8.8
Origem: 8.8.8.8 Destino: 192.168.1.100
Origem: 192.168.1.100 Destino: 8.8.8.8
Origem: 8.8.8.8 Destino: 192.168.1.100
Origem: 192.168.1.100 Destino: 8.8.8.8
Origem: 8.8.8.8 Destino: 192.168.1.100
Origem: 192.168.1.100 Destino: 8.8.8.8
Origem: 8.8.8.8 Destino: 192.168.1.100
Origem: 192.168.1.100 Destino: 8.8.8.8
Origem: 8.8.8.8 Destino: 192.168.1.100
```

**Observações:** o IP de origem alterna consoante quem está a "falar" em cada pacote — o pedido parte de `192.168.1.100`, a resposta parte de `8.8.8.8`. Confirma que cada pacote é um objeto independente, com o seu próprio par origem/destino.

---

## 3. Identificar tráfego TCP e portas

Filtrar apenas pacotes que contêm a camada TCP, e extrair as portas de origem e destino.

```python
from scapy.all import sniff, IP, TCP

pacotes = sniff(count=10)
for item in pacotes:
    if TCP in item:
        print(f"IP origem: {item[IP].src} IP destino: {item[IP].dst}")
        print(f"Porta Origem: {item[TCP].sport} Porta destino: {item[TCP].dport}")
```

**Output real** (gerado durante `curl -s http://example.com`):

```
IP origem: 192.168.1.100 IP destino: 104.20.23.154
Porta Origem: 53898 Porta destino: 80
IP origem: 104.20.23.154 IP destino: 192.168.1.100
Porta Origem: 80 Porta destino: 53898
IP origem: 192.168.1.100 IP destino: 104.20.23.154
Porta Origem: 53898 Porta destino: 80
IP origem: 192.168.1.100 IP destino: 104.20.23.154
Porta Origem: 53898 Porta destino: 80
IP origem: 104.20.23.154 IP destino: 192.168.1.100
Porta Origem: 80 Porta destino: 53898
IP origem: 104.20.23.154 IP destino: 192.168.1.100
Porta Origem: 80 Porta destino: 53898
IP origem: 192.168.1.100 IP destino: 104.20.23.154
Porta Origem: 53898 Porta destino: 80
IP origem: 192.168.1.100 IP destino: 104.20.23.154
Porta Origem: 53898 Porta destino: 80
IP origem: 104.20.23.154 IP destino: 192.168.1.100
Porta Origem: 80 Porta destino: 53898
IP origem: 104.20.23.154 IP destino: 192.168.1.100
Porta Origem: 80 Porta destino: 53898
```

**Observações:**

- Porta **80** é a porta padrão do protocolo HTTP — mantém-se fixa do lado do servidor
- Porta **53898** é uma porta efémera, atribuída automaticamente pelo sistema operativo para esta ligação específica; muda a cada nova ligação, sem indicar nada suspeito
- A condição `if TCP in item` filtra corretamente os pacotes ICMP (que não têm camada TCP), evitando erros ao tentar aceder a `item[TCP]` num pacote que não a tem

---

## Princípio-chave para deteção de port scan

Um port scan caracteriza-se por: **mesmo IP de destino + muitas portas de destino diferentes, num curto espaço de tempo.**

A porta de origem (efémera) muda naturalmente em qualquer ligação normal e não é, por si só, indicador de nada suspeito. O sinal relevante está na **variação da porta de destino** para um único alvo — é isto que o próximo módulo (deteção de port scan) vai contar e avaliar.

---

## Próximos passos

- Contar portas de destino distintas por IP de origem, num intervalo de tempo
- Definir um limiar (threshold) a partir do qual o comportamento é considerado suspeito
- Testar com Kali Linux a gerar um scan real (ex: `nmap`)
