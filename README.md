# NSIP — Network Security Intelligence Platform

Sistema híbrido de segurança de rede que combina deteção estática de intrusões (Suricata IDS) com um motor adaptativo de Machine Learning, num dashboard de monitorização em tempo real.

Projeto final de curso desenvolvido por **Tomás**, no âmbito da Licenciatura em Engenharia Informática do Instituto Politécnico de Tomar (IPT).

## Visão Geral

O NSIP resolve o problema clássico dos IDS tradicionais: regras estáticas não apanham ameaças zero-day, mas sistemas puramente adaptativos demoram a "aprender" o que é tráfego normal. A solução combina os dois:

- **Camada Estática** — Suricata IDS + blocklists (Emerging Threats), proteção imediata desde o dia 1
- **Camada Adaptativa** — Isolation Forest treinado com transfer learning (CICIDS2017 → tráfego real do utilizador)
- **Modo Rede Pública** — análise limitada exclusivamente ao tráfego do próprio dispositivo (RGPD-compliant)
- **Dashboard** — interface web em Flask com visualização de alertas e tráfego em tempo real

## Motivação

Sistemas de deteção de intrusões tradicionais dependem de regras estáticas, incapazes de identificar ameaças desconhecidas (zero-day). Por outro lado, sistemas puramente baseados em Machine Learning têm um período de aprendizagem inicial durante o qual a rede fica desprotegida. O NSIP propõe uma arquitetura híbrida que resolve este compromisso, mantendo proteção imediata enquanto o motor adaptativo aprende o comportamento normal da rede.

## Stack Tecnológico

Python · Scapy · Suricata · scikit-learn · Flask · pfSense · VirtualBox

## Estado do Projeto

🚧 Em desenvolvimento ativo — desenvolvimento diário documentado por fases em `docs/`.

## Estrutura

- `src/` — código-fonte (captura, ML, dashboard)
- `docs/` — documentação e progresso por fase
- `config/` — configurações (Suricata, pfSense)
- `data/` — datasets (não versionados)
- `notebooks/` — exploração de dados e experimentação

## Autor

**Tomás**
Instituto Politécnico de Tomar — Engenharia Informática
