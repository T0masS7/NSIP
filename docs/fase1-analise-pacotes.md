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

## 4. Deteção de port scan

Combinando os conceitos anteriores (IP, TCP, portas), construímos um detetor simples de port scan: contar quantas portas de destino _diferentes_ cada IP de origem contactou, e assinalar como suspeito quem ultrapassar um limite definido.

### Estrutura de dados

A escolha de estrutura foi deliberada: um **dicionário** (`dict`) mapeia cada IP de origem a um **set** de portas — o dicionário permite associar cada IP à sua informação, e o set garante que portas repetidas não são contadas duas vezes (se um IP contactar a porta 80 dez vezes, isso conta como "1 porta", não 10).

```python
from scapy.all import sniff, IP, TCP

pacotes = sniff(timeout=30)
mapa_ips = {}
limite = 10

for item in pacotes:
    if TCP in item:
        Porta_dst = item[TCP].dport
        IP_src = item[IP].src
        if IP_src not in mapa_ips:
            mapa_ips[IP_src] = {Porta_dst}
        else:
            mapa_ips[IP_src].add(Porta_dst)

for ip in mapa_ips:
    contagem = len(mapa_ips[ip])
    if contagem > limite:
        print(f"Endereço IP suspeito {ip}, ultrapassou o limite! ({contagem} portas diferentes)")
    else:
        print(f"IP normal {ip} — {contagem} portas diferentes")
```

### Teste com nmap (Kali Linux)

Para validar o detetor, foi gerado tráfego de scan real a partir do Kali Linux (`192.168.1.101`) contra o Ubuntu Server (`192.168.1.100`), usando a ferramenta `nmap`:

```
nmap 192.168.1.100
```

**Output real do detetor:**

```
Endereço IP suspeito 192.168.1.101, ultrapassou o limite! (812 portas diferentes)
```

O `nmap`, mesmo sem qualquer opção especial, testa por defeito as 1000 portas mais comuns rapidamente — não foi pensado para ser discreto, mas rápido e eficaz. Isto confirma que scans "básicos" são claramente detetáveis; só técnicas de evasão específicas (scans lentos, distribuídos por vários IPs, fragmentação) tornam a deteção mais difícil.

### Limitações identificadas

**Threshold demasiado sensível para tráfego real:** um limite de 10 portas diferentes é adequado para testes controlados, mas seria pouco realista em produção. Navegação web normal pode facilmente contactar mais de 10 portas/IPs diferentes em poucos segundos (CDNs, analytics, anúncios, fontes de sites diferentes), gerando falsos positivos.

**Falta de granularidade por IP de destino:** a implementação atual conta portas diferentes por IP de origem, sem separar por IP de destino. Isto significa que não distingue "10 portas no mesmo alvo" (fortemente indicativo de scan direcionado) de "10 portas espalhadas por 10 destinos diferentes" (possivelmente navegação normal). Uma versão mais robusta exigiria uma estrutura aninhada — `IP_origem → IP_destino → set de portas` — para avaliar o padrão de forma mais precisa.

### Versão 2 — granularidade por par (IP origem, IP destino)

A versão inicial contava portas diferentes apenas por IP de origem, sem separar por destino — não distinguia "muitas portas no mesmo alvo" de "poucas portas espalhadas por vários alvos". Esta segunda versão resolve isso com uma estrutura de dados aninhada.

**Estrutura de dados:** um dicionário de três níveis — `IP_origem → IP_destino → set de portas`. A construção exige distinguir três casos ao processar cada pacote:

- **IP origem nunca visto:** cria a entrada completa de raiz (dicionário interior + set, tudo novo)
- **IP origem já existe, mas este IP destino é novo para ele:** cria só a entrada do novo destino, sem apagar os destinos já registados
- **Par (origem, destino) já existe:** apenas adiciona a porta nova ao set já existente

```python
from scapy.all import sniff, IP, TCP

pacotes = sniff(timeout=30)
mapa_ips = {}
limite = 10

for item in pacotes:
    if TCP in item:
        Porta_dst = item[TCP].dport
        IP_src = item[IP].src
        IP_dst = item[IP].dst

        if IP_src not in mapa_ips:
            mapa_ips[IP_src] = {IP_dst: {Porta_dst}}
        else:
            if IP_dst not in mapa_ips[IP_src]:
                mapa_ips[IP_src][IP_dst] = {Porta_dst}
            else:
                mapa_ips[IP_src][IP_dst].add(Porta_dst)

for ip in mapa_ips:
    for destino in mapa_ips[ip]:
        contagem = len(mapa_ips[ip][destino])
        if contagem > limite:
            print(f"Endereço IP suspeito {ip} está a contactar muitas portas no destino {destino}! ({contagem} portas diferentes)")
        else:
            print(f"IP normal {ip} — {contagem} portas diferentes no destino {destino}")
```

**Teste com nmap (mesma configuração da versão anterior):**

```
Endereço IP suspeito 192.168.1.101 está a contactar muitas portas no destino 192.168.1.100! (993 portas diferentes)
IP normal 192.168.1.100 — 3 portas diferentes no destino 192.168.1.101
```

**Observações:**

O resultado agora atribui claramente o comportamento suspeito ao par correto (Kali → Ubuntu Server, 993 portas), em vez de um número solto sem contexto de destino.

Interessante: o **Ubuntu Server também aparece na lista**, como IP de origem de 3 portas diferentes contactando o Kali. Isto não é um scan por parte do servidor — são as respostas TCP (SYN-ACK/RST) que o servidor devolve ao Kali durante o scan. O detetor, tal como está, não distingue entre **conexões iniciadas** e **respostas a conexões de terceiros**; conta apenas volume de portas diferentes contactadas, independentemente de quem "começou" a comunicação. Neste caso o threshold (10) ainda separa claramente o atacante (993) da resposta da vítima (3), mas é uma limitação a ter em conta: um sistema de deteção mais maduro distinguiria pacotes SYN (início de ligação) de SYN-ACK/ACK (resposta), para evitar classificar a vítima como também suspeita em cenários com thresholds mais próximos.

### Limitações remanescentes

- Não distingue direção da ligação (quem iniciou vs quem respondeu)
- Threshold ainda fixo e arbitrário, sem base em tráfego real observado
- Sem dimensão temporal (a contagem é sobre toda a janela de captura, não sobre picos de atividade num curto intervalo)
