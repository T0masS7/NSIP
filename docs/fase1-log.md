# Fase 1 — Log de Desenvolvimento

## Objetivo da fase

Montar a infraestrutura de rede virtual que serve de base ao desenvolvimento do NSIP: um homelab com firewall/router (pfSense), servidor de testes (Ubuntu Server) e máquina de testes ofensivos (Kali Linux), totalmente isolado do resto da rede do autor.

---

## 23-24 julho — Setup inicial

- VM `ubuntu-server-nsip` criada no VirtualBox (2 vCPU, 2GB RAM, 20GB disco)
- Ubuntu Server 22.04 LTS instalado (instalação mínima)
- OpenSSH server instalado e testado

## 25 julho — pfSense e rede base

- VM `pfsense-nsip` criada (1 vCPU, 1GB RAM, 8GB disco)
- pfSense CE 2.8.1 instalado
- Interfaces configuradas:
  - **WAN** (em0): DHCP via NAT — `10.0.2.15/24`
  - **LAN** (em1): estática — `192.168.1.1/24`, DHCP server ativo (`.100`–`.199`)
- Ubuntu Server ligado à rede interna (`nsip-lan`), recebendo `192.168.1.100` via DHCP
- Wizard de configuração inicial do pfSense concluído (hostname `nsip-firewall`, timezone `Europe/Lisbon`)
- Conectividade confirmada: Internet → WAN pfSense → LAN pfSense → Ubuntu Server
- Repositório GitHub `NSIP` criado e estruturado (`src/`, `docs/`, `config/`, `data/`, `notebooks/`)

## 26 julho — VLANs, firewall rules e Kali

### Segmentação de rede

- VLAN 10 (`VLAN10_LAB`) criada sobre a interface LAN (`em1`), com IP `192.168.10.1/24`
- Interface `OPT1` associada à VLAN10 e ativada

### Regras de firewall

Por defeito, o pfSense bloqueia todo o tráfego em interfaces novas ("deny by default"). Foram criadas duas regras na VLAN10, nesta ordem (a ordem é relevante — processamento top-down):

1. **Block** — VLAN10 → rede LAN (`192.168.1.0/24`): isola a VLAN de teste dos restantes dispositivos
2. **Allow** — VLAN10 → qualquer destino: permite saída para a internet

### Kali Linux

- VM `kali-linux` importada (imagem pré-configurada da Kali oficial para VirtualBox)
- Ligada à rede `nsip-lan`, recebendo `192.168.1.101`
- Layout de teclado corrigido para PT-PT
- Sistema atualizado (`apt update && apt upgrade`)
- Conectividade confirmada com pfSense e Ubuntu Server (0% packet loss)

### Ambiente de desenvolvimento

- IP estático configurado no Ubuntu Server via Netplan (`192.168.1.100/24`, gateway `192.168.1.1`)
- Segunda interface de rede (Host-only, `192.168.56.100/24`) adicionada ao Ubuntu Server para permitir acesso SSH direto a partir do PC anfitrião, sem depender da rede interna do lab
- VirtualBox Guest Additions instaladas no Ubuntu Server
- Git instalado e configurado no Ubuntu Server
- Python 3.10.12 + pip 22.0.2 confirmados como pré-instalados
- Snapshots de segurança ("setup-inicial-completo") criados nas 3 VMs

---

## Topologia da rede

Internet
|
| (NAT)
v
pfSense (nsip-firewall)
WAN: 10.0.2.15
LAN: 192.168.1.1
|
+-- LAN (192.168.1.0/24)
| +-- Ubuntu Server -- 192.168.1.100
| +-- Kali Linux -- 192.168.1.101
|
+-- VLAN10 (192.168.10.0/24) -- isolada da LAN
[ainda sem dispositivos ligados]

## Screenshots

Ver `docs/screenshots/` para capturas do dashboard do pfSense, configuração de rede e testes de conectividade.

## Próximos passos

- Captura de tráfego com Python + Scapy no Ubuntu Server
- Deteção simples de port scan
- Testes práticos de isolamento da VLAN10 com um dispositivo real
