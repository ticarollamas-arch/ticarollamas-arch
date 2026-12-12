<p align="center"><img src="assets/banner.svg" alt="Ana Caroline Lamas — Hacker Ética, Red Team Specialist, AppSec e DevSecOps" width="100%"></p>

<h1 align="center">Ana Caroline Lamas</h1>

<p align="center">
  <b>Hacker Ética · Red Team Specialist · Software Developer · AppSec | DevSecOps</b><br>
  Fundadora do <b>CyberHuntLab</b> · Nova Lima, MG – Brasil
</p>

<p align="center">
  <a href="https://linkedin.com/in/ana-caroline-lamas-605152351"><img src="https://img.shields.io/badge/LinkedIn-Ana_Caroline_Lamas-0A66C2?logo=linkedin&logoColor=white" alt="LinkedIn"></a>
  <a href="https://instagram.com/anacarolinelamas"><img src="https://img.shields.io/badge/Instagram-@anacarolinelamas-E4405F?logo=instagram&logoColor=white" alt="Instagram"></a>
  <a href="mailto:acarollamas@gmail.com"><img src="https://img.shields.io/badge/Email-acarollamas@gmail.com-EA4335?logo=gmail&logoColor=white" alt="Email"></a>
  <a href="https://cyberhuntlab.com.br"><img src="https://img.shields.io/badge/Site-cyberhuntlab.com.br-111111" alt="Site"></a>
  <img src="https://img.shields.io/badge/GSoC_2026-BRL--CAD-8B5CF6?logo=google&logoColor=white" alt="GSoC 2026 BRL-CAD">
</p>

---

```bash
$ whoami
ana_caroline_lamas  # hacker ética · red team · appsec · devsecops

$ cat foco.txt
- Red Team e bug bounty autorizado: reconhecimento, varredura e controle de acesso
- AppSec: análise estática, taint analysis, OWASP Top 10, CWE/CVE/CVSS
- DevSecOps: segurança no pipeline (GitHub Actions, Docker, cloud)
- Desenvolvimento de ferramentas de segurança em Python
```

Desenvolvo ferramentas de segurança — reconhecimento, varredura e teste de controle de acesso para bug bounty autorizado — com atuação em Red Team e Blue Team. Parto de um problema e desenho a solução inteira: de onde vêm os dados, o que pode dar errado, quem decide o quê e como provar que funciona. Depois implemento em Python, no terminal, e publico.

## 🔓 Contribuições de segurança open source

| Projeto | Contribuição | Status |
|---|---|---|
| **Kubernetes** (kube-apiserver) | [PR #144835](https://github.com/kubernetes/kubernetes/pull/144835): a revogação da chave KMSv2 passa a bloquear novas escritas quando o plugin está unhealthy (corrige [#138950](https://github.com/kubernetes/kubernetes/issues/138950)), com teste de regressão | Em revisão |
| **Kubernetes** (kubelet) | Correção do desvio na verificação de credencial de pull de imagem ([#137024](https://github.com/kubernetes/kubernetes/issues/137024)) | [Branch da correção](https://github.com/ticarollamas-arch/kubernetes/tree/fix-pull-record-lookup-137024) |

## 📌 Projetos em destaque

| Projeto | O que faz |
|---|---|
| [cwehunt](https://github.com/ticarollamas-arch/cwehunt) | Scanner de vulnerabilidades por templates para bug bounty autorizado, só com a biblioteca padrão do Python: trava de escopo, menos falso positivo e cada achado explicado com o comando para reproduzir |
| [cyber-hunter-lab-integrated-v2](https://github.com/ticarollamas-arch/cyber-hunter-lab-integrated-v2) | Motor de pesquisa de vulnerabilidades com escopo versionado, aprovação humana para testes ativos e trilha de auditoria |
| [go-traversal-detector](https://github.com/ticarollamas-arch/go-traversal-detector) | Análise estática que encontra *path traversal* em código Go e confere se existe barreira de contenção antes de apontar o candidato |
| [chattogitbounty](https://github.com/ticarollamas-arch/chattogitbounty) | Agente de terminal em Python para bug bounty autorizado, inventário e relatórios |

## 🌐 Open Source · Google Summer of Code 2026

<table>
<tr>
<td width="110" align="center"><img src="https://img.shields.io/badge/GSoC-2026-4285F4?logo=google&logoColor=white" alt="GSoC 2026"></td>
<td>
Participei do <b>Google Summer of Code 2026</b> nos projetos da organização open source <b><a href="https://brlcad.org">BRL-CAD</a></b> — sistema de modelagem sólida 3D (CSG) de código aberto.
Atuei na administração do programa pela organização: prazos, avaliações e suporte aos contribuidores dos projetos.
</td>
</tr>
</table>

## 🛡️ Áreas de atuação

| Área | O que faço |
|---|---|
| 🎩 **Hacking ético / Red Team** | Reconhecimento passivo, mapeamento de superfície de ataque e testes de controle de acesso, sempre dentro de escopo autorizado |
| 🔐 **AppSec** | Revisão de código, análise estática, classificação por CWE e priorização por CVSS |
| ⚙️ **DevSecOps** | Segurança no ciclo de entrega: CI/CD, containers, segredos e deploy em cloud |
| 💻 **Desenvolvimento** | Ferramentas de linha de comando e aplicações web em Python e TypeScript |
| 🧪 **CyberHuntLab** | Laboratório próprio de pesquisa e ferramentas de segurança |

## 🧭 Como eu desenho uma solução

Os mesmos princípios aparecem em projetos de assuntos muito diferentes:

| Princípio | O que significa na prática | Onde ver |
|---|---|---|
| **Escopo e autorização primeiro** | A ferramenta recusa rodar fora do que foi autorizado e registra cada decisão. | [CWE-Cover-2.0](https://github.com/ticarollamas-arch/CWE-Cover-2.0) · [cyber-hunter-lab-integrated-v2](https://github.com/ticarollamas-arch/cyber-hunter-lab-integrated-v2) |
| **Evidência antes de alarme** | Suspeita, hipótese e achado confirmado são estados diferentes; cada alerta vem com o motivo. | [go-traversal-detector](https://github.com/ticarollamas-arch/go-traversal-detector) · [sentinel_auditoria_vercel_v2](https://github.com/ticarollamas-arch/sentinel_auditoria_vercel_v2) |
| **Dados ficam com o usuário** | Processamento no próprio aparelho ou servidor, sem enviar arquivos a terceiros quando não precisa. | [cortador-916](https://github.com/ticarollamas-arch/cortador-916) |
| **Independência de APIs de terceiros** | APIs próprias, modelos de pesos abertos e adaptadores trocáveis no lugar de dependência de provedor. | [engineering-intelligence-v2](https://github.com/ticarollamas-arch/engineering-intelligence-v2) |
| **Sistema que explica o raciocínio** | Em vez de caixa-preta, a ferramenta mostra por que chegou ao resultado. | [engineering-intelligence-v2](https://github.com/ticarollamas-arch/engineering-intelligence-v2) · [CWE-Cover-2.0](https://github.com/ticarollamas-arch/CWE-Cover-2.0) |
| **Ação com efeito exige uma pessoa** | Testes invasivos, publicações e mudanças de estado só acontecem com aprovação humana. | [cyber-hunter-lab-integrated-v2](https://github.com/ticarollamas-arch/cyber-hunter-lab-integrated-v2) |

```mermaid
flowchart LR
  P[Problema] --> E[Escopo e autorização]
  E --> L[Processamento local<br/>dados sob controle]
  L --> V[Evidência verificável]
  V --> H{Revisão humana}
  H -->|aprovado| R[Relatório ou ação]
  H -->|não| E
```

## 🧰 Soluções

Cada projeto responde a um problema específico. As demos abrem a versão publicada.

| Problema | Solução | Decisão de arquitetura | Links |
|---|---|---|---|
| Pesquisar vulnerabilidades sem sair do escopo do programa | Motor de pesquisa com escopo versionado, limite de requisições, aprovação humana para testes ativos e trilha de auditoria | Toda requisição passa por um único cliente HTTP que confere o escopo antes de sair | [código](https://github.com/ticarollamas-arch/cyber-hunter-lab-integrated-v2) · [motor (PR)](https://github.com/ticarollamas-arch/cyber-hunter-lab-integrated-v2/pull/2) |
| Reconhecimento passivo com pouco falso positivo | `cwe_discover.py`: regras declarativas por CWE e agentes de mapeamento, falso positivo e impacto antes do relatório | Exige arquivo de escopo e autorização explícita para rodar | [código](https://github.com/ticarollamas-arch/CWE-Cover-2.0) |
| Encontrar *path traversal* em código Go | Análise estática que verifica se há barreira de contenção antes de apontar o candidato | Indica onde revisar; não gera exploit | [código](https://github.com/ticarollamas-arch/go-traversal-detector) |
| Transformar um pedido vago em especificação técnica | Gerador de prompts que separa intenção, exemplos e restrições e monta requisitos com rastreabilidade | Motor determinístico no navegador; IA só como refinamento opcional | [código](https://github.com/ticarollamas-arch/engineering-intelligence-v2) · [demo](https://engineering-intelligence-v3-1.vercel.app) |
| Cortar vídeos longos em vertical com legenda, sem mandar o vídeo para a nuvem | Cortador 9:16: transcrição, escolha dos melhores trechos e gravação no navegador | O vídeo nunca sai do aparelho; só o áudio vai para transcrição, ou nada, no modo local | [código](https://github.com/ticarollamas-arch/cortador-916) · [demo](https://cortador-916.vercel.app) |
| Ver o que um domínio expõe publicamente sem atacá-lo | Auditoria externa passiva de segredos, backups e consoles expostos | Somente leitura: nenhum payload de exploração e nenhuma tentativa de login | [código](https://github.com/ticarollamas-arch/sentinel_auditoria_vercel_v2) · [demo](https://sentinelauditoriavercelv2.vercel.app) |
| Inspecionar pacotes compactados e compilados com segurança | Engenharia reversa de zip, tar e apk com mapa da arquitetura | Defesas contra ZipSlip e zip bomb antes de qualquer extração | [código](https://github.com/ticarollamas-arch/Engenharia-Reversa) |
| Transformar dados abertos da NASA em informação geoespacial | HACKMIND GeoSentinel | Construído sobre dados abertos | [código](https://github.com/ticarollamas-arch/hackmind-geosentinel) · [demo](https://hackmind-geosentinel.vercel.app) |
| Mostrar todos os projetos em um só lugar | Bancada de projetos, cada um em `/nome-do-projeto` | Uma página de entrada que leva a cada projeto | [código](https://github.com/ticarollamas-arch/bancada-cyberhuntlab--1-) · [demo](https://bancada-cyberhuntlab-1.vercel.app) |

## 🛠️ Tecnologias

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white) ![Go](https://img.shields.io/badge/Go-00ADD8?logo=go&logoColor=white) ![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white) ![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white) ![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-2088FF?logo=githubactions&logoColor=white) ![Google Cloud](https://img.shields.io/badge/Google_Cloud-4285F4?logo=googlecloud&logoColor=white) ![Vercel](https://img.shields.io/badge/Vercel-000000?logo=vercel&logoColor=white) ![Linux](https://img.shields.io/badge/Linux-FCC624?logo=linux&logoColor=black)

LLMs, modelos de pesos abertos e orquestração de agentes · OWASP Top 10 · CWE/CVE/CVSS · análise estática e *taint analysis*

## 🎓 Certificações e formação

**Segurança**
- Cibersegurança do Zero à Prática — Santander / DIO
- GenAI, Dados & Cyber — Bradesco / DIO
- Gestão de Identidades com Boas Práticas de Segurança — DIO

**Cloud**
- Fundamentos Essenciais da Infraestrutura AWS — DIO
- Gestão de Recursos na Google Cloud Platform — DIO
- Deploy e Build de Agentes em Produção; AI Boost Bites (Gemini) — Google Cloud Skills Boost

**Programação**
- Formação Java (10h+): POO, estruturas de dados, Streams (17h), Maven, testes, debugging, exceções e I/O — DIO
- Formação Python: POO, estruturas de dados, strings, coleções, data/hora e boas práticas — DIO
- Formação GitHub Certification (10h): administração, Projects, colaboração e Markdown — DIO
- Data Analysis with Python — freeCodeCamp

**IA e agentes**
- CrewAI: conceitos, ecossistema e estrutura de projetos — DIO
- Fundamentos da IA e Pensamento Crítico — DIO
- Trilhas de desenvolvimento e segurança — Santander, Google e Anthropic

---

<p align="center"><i>Segurança com escopo, evidência e responsabilidade.</i></p>
