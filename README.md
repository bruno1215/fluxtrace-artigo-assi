# FluxTrace v2.0 Estendido — Auditoria e Correlação Automatizada de Logs DBI em Executáveis Windows PE

Repositório oficial do projeto desenvolvido na disciplina de **Auditoria e Segurança de Sistemas de Informação** do **Centro de Informática da Universidade Federal de Pernambuco (CIn-UFPE)**, ministrada pelo **Prof. Dr. Jean Carlos Teixeira de Araujo**.

O estudo compreende duas fases:
1. **Etapa 01 (Replicação Experimental):** Reprodução fiel da bancada e do pipeline **FluxTrace** (*Barros et al., XXVI SBSeg 2026*), voltado à correlação de múltiplos logs de Instrumentação Binária Dinâmica (DBI) gerados pela *Pintool* **Contradef** sobre o **Intel Pin**, acrescida de um gerador sintético de telemetria PE64 em C++.
2. **Etapa 02 (Estudo Estendido e Melhorias):** Implementação do **FluxTrace v2.0**, introduzindo normalização hierárquica na matriz MITRE ATT&CK, pontuação por janela temporal, correlação inter-táticas (`TA0007` → `TA0005`), detecção de *overhead* anti-DBI e um painel visual em HTML para auditoria.

---

## Principais Melhorias Implementadas no FluxTrace v2.0

* **Normalizador Hierárquico MITRE ATT&CK (Sub-técnica $\leftrightarrow$ Técnica-Pai):** Resolve a distorção na validação cruzada com relatórios públicos do *VirusTotal*, agrupando sub-técnicas granulares (como `T1497.001`, `T1497.003` e `T1027.007`) sob suas respectivas técnicas-pai (`T1497` e `T1027`) sem perder o detalhamento forense interno.
* **Motor de Pontuação por Janela Temporal (*Time-Window Evasion Score* 0–100):** Pondera a distância sequencial de instruções até chamadas de encerramento prematuro (`ExitProcess`) e incorpora o *overhead* real de tradução JIT do Intel Pin medido em laboratório.
* **Correlação Inter-Táticas (`TA0007` $\rightarrow$ `TA0005`):** Encadeia evidências de coleta de ambiente (*Discovery*: `T1082`, `T1012`, `T1124`, `T1057`) com os gatilhos de evasão (*Defense Evasion*: `T1622`, `T1497.001`, `T1497.003`, `T1678`, `T1027.007`).
* **Dashboard Visual HTML de Auditoria:** Exporta automaticamente um painel interativo (`dashboard_auditoria_fluxtrace_v2.html`) com indicadores de risco e linha do tempo ordenada por endereço de instrução.

---

## Resumo dos Resultados Experimentais ($n = 14$ Amostras PE)

| Métrica Avaliada | FluxTrace Original (Etapa 01) | FluxTrace v2.0 Estendido (Etapa 02) | Impacto / Ganho Obtido |
| :--- | :---: | :---: | :---: |
| **Concordância Média (*Match*) com VirusTotal** | 11,89% (Mediana: 14,29%) | **48,93% (Mediana: 50,00%)** | **+37,04 p.p. (4,12$\times$ maior)** |
| **Divergência Exclusiva do VirusTotal** | 26,43% (Mediana: 28,57%) | **6,91% (Mediana: 0,00%)** | **-19,52 p.p. (elimina falsos zeros)** |
| ***Score* Médio de Confiança de Evasão (0–100)** | 60,64 (DP: 5,43) | **89,43 (DP: 4,31)** | **+28,79 pontos médios** |
| **Amostras no Limiar Crítico ($\ge 85$ pts)** | 0 / 14 (0,0%) | **12 / 14 (85,7%)** | **Triagem automatizada eficaz** |
| ***Overhead* Empírico DBI (Nativo vs. Intel Pin)** | Não mensurado | **516 ms $\rightarrow$ 531 ms** | **+15 ms (+2,91%) medidos em VM** |

---

## Como Reproduzir o Ambiente e Executar os Scripts

### 1. Requisitos de Ambiente
* **Bancada DBI (Coleta):** Máquina Virtual Windows 10 Pro 64-bit (VirtualBox 7.2, 4 vCPUs, 8 GB RAM), Intel Pin 3.30+, Pintool Contradef e compilador MinGW-w64 (`g++`).
* **Pipeline Analítico (Python):** Python 3.10 ou superior.

### 2. Instalação das Dependências Python
```bash
pip install -r requirements.txt
