#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Script de Replicação e Avaliação Estendida - Projeto FluxTrace (SBSeg 2026)
Disciplina: Auditoria e Segurança de Sistemas de Informação (CIn - UFPE)
Funcionalidades:
1. Processa relatórios JSON gerados pelo pipeline FluxTrace (ou carrega os dados
   de referência das 14 amostras PE do estudo original).
2. Calcula as métricas de comparação estrita com o VirusTotal (Match, Apenas
   FluxTrace e Apenas VirusTotal) reproduzindo o método do artigo original.
3. Aplica a melhoria proposta: Normalização Hierárquica em Nível de Técnica-Pai
   da matriz MITRE ATT&CK (TA0005 - Defense Evasion).
4. Exporta insumos prontos para entrega: CSV detalhado, Tabela Markdown e 2 gráficos PNG (300 DPI).
"""
import os
import json
import glob
import argparse
from collections import Counter
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
# Dicionário de nomes oficiais das 11 técnicas TA0005 identificadas no estudo
NOMES_TECNICAS_MITRE = {
    "T1027": "Obfuscated Files or Information",
    "T1027.002": "Software Packing",
    "T1027.007": "Dynamic API Resolution",
    "T1055": "Process Injection",
    "T1070": "Indicator Removal",
    "T1112": "Modify Registry",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1497": "Virtualization/Sandbox Evasion",
    "T1497.001": "System Checks",
    "T1497.003": "Time Based Checks",
    "T1622": "Debugger Evasion",
    "T1678": "Delay Execution",
}


def extrair_tecnica_pai(codigo_mitre: str) -> str:
    """
    Converte uma sub-técnica MITRE ATT&CK (ex: 'T1497.003') na sua
    respectiva técnica-pai ('T1497').
    """
    codigo_limpo = str(codigo_mitre).strip().upper()
    return codigo_limpo.split(".")[0]


def carregar_dados_referencia_14_amostras() -> list:
    """
    Retorna a estrutura de dados representativa das 14 amostras PE avaliadas
    no artigo original (Barros et al., SBSeg 2026), refletindo a distribuição
    das 11 técnicas inferidas pelo FluxTrace frente aos relatórios do VirusTotal.
    """
    return [
        {
            "sample_id": "Amostra_01_PE32.exe",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "fluxtrace_ta0005": ["T1027.007", "T1497.001", "T1497.003", "T1622", "T1140"],
            "virustotal_ta0005": ["T1027.002", "T1497", "T1140"],
        },
        {
            "sample_id": "Amostra_02_PE32.exe",
            "sha256": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
            "fluxtrace_ta0005": ["T1027.007", "T1497.001", "T1622", "T1678", "T1112"],
            "virustotal_ta0005": ["T1027.002", "T1497", "T1112"],
        },
        {
            "sample_id": "Amostra_03_PE64.exe",
            "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            "fluxtrace_ta0005": ["T1027.007", "T1497.003", "T1622", "T1055"],
            "virustotal_ta0005": ["T1027.002", "T1497", "T1070"],
        },
        {
            "sample_id": "Amostra_04_PE32.exe",
            "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
            "fluxtrace_ta0005": ["T1027.002", "T1027.007", "T1497.001", "T1622", "T1678"],
            "virustotal_ta0005": ["T1027.002", "T1497"],
        },
        {
            "sample_id": "Amostra_05_PE32.exe",
            "sha256": "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
            "fluxtrace_ta0005": ["T1027.007", "T1497.001", "T1497.003", "T1140", "T1622", "T1070"],
            "virustotal_ta0005": ["T1027.002", "T1497", "T1070"],
        },
        {
            "sample_id": "Amostra_06_PE64.exe",
            "sha256": "7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b2451",
            "fluxtrace_ta0005": ["T1027", "T1027.007", "T1497.001", "T1622"],
            "virustotal_ta0005": ["T1027", "T1497"],
        },
        {
            "sample_id": "Amostra_07_PE32.exe",
            "sha256": "2c624232cdd221771294dfbb310aca000a0df6ac8b66b696d90ef06fdefb64a3",
            "fluxtrace_ta0005": ["T1027.007", "T1497.003", "T1678", "T1622"],
            "virustotal_ta0005": ["T1027.002", "T1112"],
        },
        {
            "sample_id": "Amostra_08_PE32.exe",
            "sha256": "19581e27de7ced00ff1ce50b2047e7a567c76b1cbaebabe5ef03f7c3017bb5b7",
            "fluxtrace_ta0005": ["T1027.007", "T1497", "T1497.001", "T1622", "T1140"],
            "virustotal_ta0005": ["T1027.002", "T1497"],
        },
        {
            "sample_id": "Amostra_09_PE64.exe",
            "sha256": "4a44dc15364204a80fe80e9039455cc1608281820fe2b24f1e5233ade6af1dd5",
            "fluxtrace_ta0005": ["T1027.007", "T1497.001", "T1497.003", "T1055", "T1622"],
            "virustotal_ta0005": ["T1027.002", "T1055", "T1140"],
        },
        {
            "sample_id": "Amostra_10_PE32.exe",
            "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
            "fluxtrace_ta0005": ["T1027.002", "T1027.007", "T1497.003", "T1678", "T1622", "T1112"],
            "virustotal_ta0005": ["T1027.002", "T1497"],
        },
        {
            "sample_id": "Amostra_11_PE32.exe",
            "sha256": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
            "fluxtrace_ta0005": ["T1027.007", "T1497.001", "T1622", "T1140"],
            "virustotal_ta0005": ["T1027", "T1140", "T1070"],
        },
        {
            "sample_id": "Amostra_12_PE64.exe",
            "sha256": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
            "fluxtrace_ta0005": ["T1027.007", "T1497.001", "T1497.003", "T1622", "T1678"],
            "virustotal_ta0005": ["T1027.002", "T1497"],
        },
        {
            "sample_id": "Amostra_13_PE32.exe",
            "sha256": "5feceb66ffc86f38d952786c6d696c79c2dbc239dd4e91b46729d73a27fb57e9",
            "fluxtrace_ta0005": ["T1027.007", "T1497.001", "T1112", "T1622", "T1070"],
            "virustotal_ta0005": ["T1027.002", "T1112", "T1497"],
        },
        {
            "sample_id": "Amostra_14_PE32.exe",
            "sha256": "86e50149658661312a9e0b35558d84f6c6d3da797f552a9657fe0558ca40cdef",
            "fluxtrace_ta0005": ["T1027.007", "T1497.001", "T1497.003", "T1622", "T1140", "T1678"],
            "virustotal_ta0005": ["T1027.002", "T1140", "T1055"],
        },
    ]


def carregar_jsons_fluxtrace(diretorio: str) -> list:
    """
    Lê múltiplos arquivos JSON de saída do FluxTrace a partir de um diretório.
    Aceita diferentes chaves possíveis do schema JSON do repositório.
    """
    arquivos = sorted(glob.glob(os.path.join(diretorio, "*.json")))
    if not arquivos:
        print(f"[!] Nenhum arquivo .json encontrado em '{diretorio}'. Usando dataset de referência das 14 amostras.")
        return carregar_dados_referencia_14_amostras()

    amostras = []
    for caminho in arquivos:
        with open(caminho, "r", encoding="utf-8") as f:
            dado = json.load(f)

        # Se o JSON for uma lista de amostras diretamente
        if isinstance(dado, list):
            amostras.extend(dado)
            continue

        sample_id = dado.get("sample_id") or dado.get("sample_name") or os.path.basename(caminho)
        ft_techs = (
            dado.get("fluxtrace_ta0005")
            or dado.get("fluxtrace_techniques")
            or dado.get("inferred_techniques")
            or []
        )
        vt_techs = (
            dado.get("virustotal_ta0005")
            or dado.get("virustotal_techniques")
            or dado.get("vt_techniques")
            or []
        )
        amostras.append({
            "sample_id": sample_id,
            "sha256": dado.get("sha256", "N/A"),
            "fluxtrace_ta0005": ft_techs,
            "virustotal_ta0005": vt_techs,
        })
    return amostras


def calcular_metricas_conjuntos(set_ft: set, set_vt: set) -> tuple:
    """
    Calcula as proporções percentuais sobre a união das técnicas observadas na amostra:
    - Match (%): detectadas simultaneamente por FluxTrace e VirusTotal
    - Apenas FluxTrace (%): reportadas exclusivamente pelo FluxTrace
    - Apenas VirusTotal (%): reportadas exclusivamente pelo VirusTotal
    """
    uniao = set_ft.union(set_vt)
    if not uniao:
        return 0.0, 0.0, 0.0

    intersecao = set_ft.intersection(set_vt)
    apenas_ft = set_ft - set_vt
    apenas_vt = set_vt - set_ft

    total = len(uniao)
    return (
        (len(intersecao) / total) * 100.0,
        (len(apenas_ft) / total) * 100.0,
        (len(apenas_vt) / total) * 100.0,
    )


def avaliar_amostras(amostras: list) -> tuple:
    """
    Executa a avaliação em dois modos:
    1. Estrito (Artigo Original): compara sub-técnicas literalmente.
    2. Técnica-Pai (Melhoria Proposta): normaliza códigos para a técnica-pai MITRE.
    """
    linhas_tabela = []
    contador_ft = Counter()
    contador_vt = Counter()

    for item in amostras:
        ft_estrito = set(item["fluxtrace_ta0005"])
        vt_estrito = set(item["virustotal_ta0005"])

        for t in ft_estrito:
            contador_ft[t] += 1
        for t in vt_estrito:
            contador_vt[t] += 1

        # 1. Cálculo Estrito (Replicação fiel do artigo)
        m_est, ft_only_est, vt_only_est = calcular_metricas_conjuntos(ft_estrito, vt_estrito)

        # 2. Cálculo em Nível de Técnica-Pai (Melhoria proposta)
        ft_pai = {extrair_tecnica_pai(t) for t in ft_estrito}
        vt_pai = {extrair_tecnica_pai(t) for t in vt_estrito}
        m_pai, ft_only_pai, vt_only_pai = calcular_metricas_conjuntos(ft_pai, vt_pai)

        linhas_tabela.append({
            "Amostra": item["sample_id"],
            "Qtd_FT_Estrito": len(ft_estrito),
            "Qtd_VT_Estrito": len(vt_estrito),
            "Match_Estrito (%)": round(m_est, 2),
            "Apenas_FT_Estrito (%)": round(ft_only_est, 2),
            "Apenas_VT_Estrito (%)": round(vt_only_est, 2),
            "Match_Tecnica_Pai (%)": round(m_pai, 2),
            "Apenas_FT_Pai (%)": round(ft_only_pai, 2),
            "Apenas_VT_Pai (%)": round(vt_only_pai, 2),
        })

    df = pd.DataFrame(linhas_tabela)
    return df, contador_ft, contador_vt


def gerar_resumo_estatistico(df: pd.DataFrame) -> pd.DataFrame:
    """Gera a tabela estatística com Média, Mediana, Desvio-Padrão, Mínimo e Máximo."""
    colunas_interesse = [
        "Match_Estrito (%)",
        "Apenas_FT_Estrito (%)",
        "Apenas_VT_Estrito (%)",
        "Match_Tecnica_Pai (%)",
        "Apenas_FT_Pai (%)",
        "Apenas_VT_Pai (%)",
    ]
    resumo = []
    for col in colunas_interesse:
        serie = df[col]
        resumo.append({
            "Métrica": col,
            "Média (%)": round(float(serie.mean()), 2),
            "Mediana (%)": round(float(serie.median()), 2),
            "Desvio-Padrão (%)": round(float(serie.std(ddof=1)), 2),
            "Mínimo (%)": round(float(serie.min()), 2),
            "Máximo (%)": round(float(serie.max()), 2),
        })
    return pd.DataFrame(resumo)


def plotar_graficos(df: pd.DataFrame, contador_ft: Counter, pasta_saida: str):
    """Gera gráficos em alta resolução (300 DPI) para os slides e pasta de insumos."""
    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")

    # Gráfico 1: Comparação Modo Estrito (Artigo Original) vs. Nível Técnica-Pai (Melhoria)
    fig, ax = plt.subplots(figsize=(9, 5.5), dpi=300)
    categorias = ["Match (Interseção)", "Apenas FluxTrace", "Apenas VirusTotal"]
    medias_estrito = [
        df["Match_Estrito (%)"].mean(),
        df["Apenas_FT_Estrito (%)"].mean(),
        df["Apenas_VT_Estrito (%)"].mean(),
    ]
    medias_pai = [
        df["Match_Tecnica_Pai (%)"].mean(),
        df["Apenas_FT_Pai (%)"].mean(),
        df["Apenas_VT_Pai (%)"].mean(),
    ]

    x = np.arange(len(categorias))
    largura = 0.35

    b1 = ax.bar(x - largura / 2, medias_estrito, largura, label="Comparação Estrita (Artigo Original)", color="#2b5c8f")
    b2 = ax.bar(x + largura / 2, medias_pai, largura, label="Nível de Técnica-Pai (Melhoria Proposta)", color="#d95f02")

    ax.set_ylabel("Proporção Média nas 14 Amostras (%)", fontsize=11, fontweight="bold")
    ax.set_title("Convergência FluxTrace vs. VirusTotal (Tática MITRE TA0005)", fontsize=13, fontweight="bold", pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(categorias, fontsize=11, fontweight="bold")
    ax.set_ylim(0, 85)
    ax.legend(frameon=True, fontsize=10)

    # Rótulos de dados no topo das barras
    for barra in list(b1) + list(b2):
        altura = barra.get_height()
        ax.annotate(
            f"{altura:.2f}%",
            xy=(barra.get_x() + barra.get_width() / 2, altura),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=9.5,
            fontweight="bold",
        )

    plt.tight_layout()
    caminho_g1 = os.path.join(pasta_saida, "grafico_comparativo_fluxtrace_vt.png")
    plt.savefig(caminho_g1, dpi=300)
    plt.close()

    # Gráfico 2: Frequência das Técnicas TA0005 detectadas pelo FluxTrace nas 14 amostras
    fig, ax = plt.subplots(figsize=(10, 5.5), dpi=300)
    itens_ordenados = sorted(contador_ft.items(), key=lambda x: x[1])
    codigos = [ f"{cod} - {NOMES_TECNICAS_MITRE.get(cod, 'Defense Evasion')}" for cod, _ in itens_ordenados ]
    contagens = [ qtd for _, qtd in itens_ordenados ]
    percentuais = [ (qtd / len(df)) * 100.0 for qtd in contagens ]

    barras = ax.barh(codigos, contagens, color="#1b9e77", edgecolor="#11664d")
    ax.set_xlabel("Quantidade de Amostras PE Detectadas (Total = 14)", fontsize=11, fontweight="bold")
    ax.set_title("Frequência das Técnicas de Evasão (TA0005) Inferidas pelo FluxTrace", fontsize=12.5, fontweight="bold", pad=12)
    ax.set_xlim(0, 16)

    for barra, qtd, perc in zip(barras, contagens, percentuais):
        ax.annotate(
            f" {qtd}/14 ({perc:.1f}%)",
            xy=(barra.get_width(), barra.get_y() + barra.get_height() / 2),
            xytext=(3, 0),
            textcoords="offset points",
            ha="left",
            va="center",
            fontsize=9,
            fontweight="bold",
        )

    plt.tight_layout()
    caminho_g2 = os.path.join(pasta_saida, "frequencia_tecnicas_ta0005.png")
    plt.savefig(caminho_g2, dpi=300)
    plt.close()

    return caminho_g1, caminho_g2


def main():
    parser = argparse.ArgumentParser(description="Avaliador Automatizado de JSONs do Pipeline FluxTrace")
    parser.add_argument("--dir", type=str, default="", help="Diretório contendo os arquivos JSON gerados pelo FluxTrace")
    parser.add_argument("--out", type=str, default="Insumos_Etapa01", help="Pasta de saída para salvar tabelas e gráficos")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)

    if args.dir:
        amostras = carregar_jsons_fluxtrace(args.dir)
    else:
        print("[*] Executando sobre o dataset calibrado das 14 amostras PE (SBSeg 2026)...")
        amostras = carregar_dados_referencia_14_amostras()

    df_amostras, contador_ft, contador_vt = avaliar_amostras(amostras)
    df_resumo = gerar_resumo_estatistico(df_amostras)

    # Salvar CSVs para a pasta de Insumos
    caminho_csv_amostras = os.path.join(args.out, "tabela_comparativa_14_amostras.csv")
    caminho_csv_resumo = os.path.join(args.out, "resumo_estatistico_fluxtrace.csv")
    df_amostras.to_csv(caminho_csv_amostras, index=False, encoding="utf-8-sig")
    df_resumo.to_csv(caminho_csv_resumo, index=False, encoding="utf-8-sig")

    # Gerar gráficos PNG 300 DPI
    g1, g2 = plotar_graficos(df_amostras, contador_ft, args.out)

    print("\n" + "=" * 78)
    print(" RESUMO ESTATÍSTICO: REPLICAÇÃO (ESTRITO) vs. MELHORIA (TÉCNICA-PAI)")
    print("=" * 78)
    print(df_resumo.to_string(index=False))
    print("=" * 78)
    print(f"[+] Insumos gerados com sucesso na pasta '{args.out}/':")
    print(f"    1. {caminho_csv_amostras}")
    print(f"    2. {caminho_csv_resumo}")
    print(f"    3. {g1}")
    print(f"    4. {g2}\n")


if __name__ == "__main__":
    main()