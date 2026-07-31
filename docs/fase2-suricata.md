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

---

## Regra de deteção de brute force

### Diferença face ao port scan

Um port scan caracteriza-se por muitas **portas diferentes** contactadas rapidamente no mesmo destino. Um ataque de brute force é o oposto na dimensão relevante: muitas **tentativas repetidas à mesma porta/serviço**, do mesmo IP de origem, num curto espaço de tempo — tipicamente contra serviços de autenticação como SSH.

Isto implica duas diferenças na regra face às anteriores:

- **Sem restrição de flags SYN:** ao contrário do port scan (onde interessa apenas o pedido inicial), um brute force exige que a ligação **se complete**, para que o cliente consiga enviar credenciais. Restringir a `flags:S` perderia exatamente o tráfego relevante.
- **`track by_src` em vez de `by_both`:** o destino é sempre o mesmo (a porta 22 do servidor alvo), por isso não há necessidade de separar por par origem-destino — interessa apenas quantas vezes cada IP de origem tentou.

### Regra

```
alert tcp any any -> any 22 (msg:"Tentativa login brute force"; threshold:type limit, track by_src, count 6, seconds 60; sid:1000003; rev:1;)
```

Threshold calibrado para separar comportamento humano de automatizado: um utilizador a testar passwords manualmente dificilmente excede 5-6 tentativas por minuto, enquanto uma ferramenta de brute force facilmente ultrapassa esse valor em segundos.

### Teste automatizado (Kali Linux)

Tentativas de ligação SSH geradas em loop, sem completar autenticação:

```bash
for i in $(seq 1 10); do
    ssh tomas@192.168.1.100 -o ConnectTimeout=2 -o BatchMode=yes
done
```

**Resultado:** as três regras customizadas dispararam simultaneamente para o mesmo tráfego, cada uma da sua perspetiva:

```json
{"signature_id":1000001,"signature":"Tentaram aceder por ssh"}
{"signature_id":1000002,"signature":"Possível port scan detetado"}
{"signature_id":1000003,"signature":"Tentativa login brute force"}
```

### Observações

Este resultado demonstra como um IDS real opera: múltiplas regras avaliam o mesmo tráfego em paralelo, cada uma sob um critério diferente, sem que haja "uma regra vencedora" — são camadas de deteção complementares.

É também uma confirmação prática da limitação identificada na regra de port scan: por não distinguir "muitas portas diferentes" de "muitas tentativas na mesma porta", o brute force contra a porta 22 também ativa a regra 1000002 (port scan), além da regra 1000003 (brute force) que é a mais especificamente correta para este cenário. Isto reforça a necessidade de, no futuro, tornar as regras mutuamente exclusivas ou hierarquizar a severidade dos alertas consoante a especificidade da deteção.

---

## Blocklists — Emerging Threats

### Conceito

Até este ponto, as regras customizadas (SSH, port scan, brute force) detetam **comportamento** — padrões de tráfego definidos manualmente. As blocklists seguem uma lógica complementar: em vez de avaliar o comportamento, avaliam a **origem** do tráfego — listas de milhares de endereços IP já reportados como maliciosos (servidores de comando de botnets, IPs associados a scans em massa, spam), mantidas e atualizadas pela comunidade de segurança.

**Emerging Threats Open** é uma das fontes mais usadas, gratuita e atualizada com frequência, usada por organizações reais em produção.

### Trade-off entre as duas abordagens

- **Regras de comportamento** (as customizadas) — funcionam mesmo contra atacantes com IPs nunca antes vistos, porque avaliam o padrão de atividade no momento; têm maior risco de falsos positivos.
- **Blocklists** — muito precisas para ameaças já conhecidas globalmente, mas cegas a um atacante genuinamente novo, cujo IP ainda não foi reportado por ninguém.

As duas camadas são complementares, não substitutas uma da outra.

### Atualização das regras

O Suricata inclui a ferramenta `suricata-update`, especificamente desenhada para descarregar e gerir regras de fontes externas:

```bash
sudo suricata-update
```

Por defeito usa a fonte `--etopen` (Emerging Threats Open). Resultado da primeira execução:

```
Loaded 67996 rules.
Enabled 52059 rules.
Writing rules to /var/lib/suricata/rules/suricata.rules
```

### Problema encontrado: caminho de regras divergente

Após reiniciar o Suricata, o número de regras carregadas continuava em `rules_loaded: 3` — só as regras customizadas, sem as novas 52 mil.

**Causa:** o `suricata-update` escreve por padrão em `/var/lib/suricata/rules/`, mas a configuração inicial do Suricata (`default-rule-path` em `suricata.yaml`) apontava para `/etc/suricata/rules/` — uma pasta diferente, onde o ficheiro `suricata.rules` das novas regras nunca existiu. O Suricata continuava a encontrar apenas o `local.rules` (as regras customizadas), que tinha sido criado manualmente nesse caminho.

**Correção:**

1. Alterado o `default-rule-path` no `suricata.yaml` para o caminho padrão do `suricata-update`:

```yaml
default-rule-path: /var/lib/suricata/rules
```

2. Movido o `local.rules` para o mesmo caminho, já que os ficheiros listados em `rule-files` (sem caminho completo) são resolvidos relativamente ao `default-rule-path`:

```bash
sudo mv /etc/suricata/rules/local.rules /var/lib/suricata/rules/local.rules
```

Sem este segundo passo, as regras customizadas deixariam de ser encontradas após a mudança do `default-rule-path` — o ficheiro continuaria fisicamente no caminho antigo, que o Suricata já não consultaria.

### Confirmação

Após reiniciar o serviço, o log de estatísticas confirmou o carregamento correto:

```json
"detect":{"engines":[{"rules_loaded":52062,"rules_failed":0}]}
```

52.062 regras carregadas sem falhas — as 52.059 da Emerging Threats mais as 3 customizadas.

### Nota sobre diagnóstico

Uma dificuldade adicional no processo foi confirmar a informação correta: as primeiras leituras do `eve.json` mostravam entradas de estatísticas **desatualizadas**, geradas pela instância anterior do Suricata antes de cada restart. Só a comparação cuidadosa dos timestamps (`last_reload` face à hora real do restart) permitiu perceber que não era um problema persistente, mas sim uma leitura prematura do log antes da nova instância gerar a sua primeira entrada de estatísticas.

### Próximos passos

- Testar deteção com um IP conhecido nas blocklists (ex: listas de teste públicas)
- Integração Python — ler alertas do `eve.json` e guardar em SQLite---

## Blocklists — Emerging Threats

### Conceito

Até este ponto, as regras customizadas (SSH, port scan, brute force) detetam **comportamento** — padrões de tráfego definidos manualmente. As blocklists seguem uma lógica complementar: em vez de avaliar o comportamento, avaliam a **origem** do tráfego — listas de milhares de endereços IP já reportados como maliciosos (servidores de comando de botnets, IPs associados a scans em massa, spam), mantidas e atualizadas pela comunidade de segurança.

**Emerging Threats Open** é uma das fontes mais usadas, gratuita e atualizada com frequência, usada por organizações reais em produção.

### Trade-off entre as duas abordagens

- **Regras de comportamento** (as customizadas) — funcionam mesmo contra atacantes com IPs nunca antes vistos, porque avaliam o padrão de atividade no momento; têm maior risco de falsos positivos.
- **Blocklists** — muito precisas para ameaças já conhecidas globalmente, mas cegas a um atacante genuinamente novo, cujo IP ainda não foi reportado por ninguém.

As duas camadas são complementares, não substitutas uma da outra.

### Atualização das regras

O Suricata inclui a ferramenta `suricata-update`, especificamente desenhada para descarregar e gerir regras de fontes externas:

```bash
sudo suricata-update
```

Por defeito usa a fonte `--etopen` (Emerging Threats Open). Resultado da primeira execução:

```
Loaded 67996 rules.
Enabled 52059 rules.
Writing rules to /var/lib/suricata/rules/suricata.rules
```

### Problema encontrado: caminho de regras divergente

Após reiniciar o Suricata, o número de regras carregadas continuava em `rules_loaded: 3` — só as regras customizadas, sem as novas 52 mil.

**Causa:** o `suricata-update` escreve por padrão em `/var/lib/suricata/rules/`, mas a configuração inicial do Suricata (`default-rule-path` em `suricata.yaml`) apontava para `/etc/suricata/rules/` — uma pasta diferente, onde o ficheiro `suricata.rules` das novas regras nunca existiu. O Suricata continuava a encontrar apenas o `local.rules` (as regras customizadas), que tinha sido criado manualmente nesse caminho.

**Correção:**

1. Alterado o `default-rule-path` no `suricata.yaml` para o caminho padrão do `suricata-update`:

```yaml
default-rule-path: /var/lib/suricata/rules
```

2. Movido o `local.rules` para o mesmo caminho, já que os ficheiros listados em `rule-files` (sem caminho completo) são resolvidos relativamente ao `default-rule-path`:

```bash
sudo mv /etc/suricata/rules/local.rules /var/lib/suricata/rules/local.rules
```

Sem este segundo passo, as regras customizadas deixariam de ser encontradas após a mudança do `default-rule-path` — o ficheiro continuaria fisicamente no caminho antigo, que o Suricata já não consultaria.

### Confirmação

Após reiniciar o serviço, o log de estatísticas confirmou o carregamento correto:

```json
"detect":{"engines":[{"rules_loaded":52062,"rules_failed":0}]}
```

52.062 regras carregadas sem falhas — as 52.059 da Emerging Threats mais as 3 customizadas.

### Nota sobre diagnóstico

Uma dificuldade adicional no processo foi confirmar a informação correta: as primeiras leituras do `eve.json` mostravam entradas de estatísticas **desatualizadas**, geradas pela instância anterior do Suricata antes de cada restart. Só a comparação cuidadosa dos timestamps (`last_reload` face à hora real do restart) permitiu perceber que não era um problema persistente, mas sim uma leitura prematura do log antes da nova instância gerar a sua primeira entrada de estatísticas.

### Próximos passos

- Testar deteção com um IP conhecido nas blocklists (ex: listas de teste públicas)
- Integração Python — ler alertas do `eve.json` e guardar em SQLite
