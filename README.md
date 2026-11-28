# Análise Exploratória e Diagnóstica de Intrusão de Rede

Projeto Integrador II — Tecnologia em Ciência de Dados — Fatec Ourinhos

Análise de **25.192 conexões de rede** para responder a duas perguntas: **o que** diferencia o tráfego normal de um ataque e **por que** as conexões anômalas acontecem.

> O escopo é exploratório e diagnóstico. **Não há modelagem preditiva**: a regressão logística é usada apenas para explicar associações, não para prever novas conexões.

---

## Problema

> Como podemos diferenciar o tráfego de uma rede segura (`normal`) de um ataque cibernético (`anomaly`) analisando o comportamento das conexões?

## Hipótese inicial

Ataques se diferenciam do tráfego seguro por concentração em protocolos específicos (como ICMP) e flags de conexão incompletas ou rejeitadas (S0 e REJ), além de altas taxas de erro SYN e taxa de login bem-sucedido quase nula.

**Veredito:** confirmada parcialmente. As flags, o erro SYN e a ausência de login se confirmaram. O ICMP não: 84,2% do tráfego ICMP é anômalo, mas o ICMP responde por apenas 11,9% dos ataques — o volume está no TCP.

---

## Base de dados

| Item | Valor |
|---|---|
| Registros | 25.192 conexões |
| Variáveis originais | 42 |
| Classe `normal` | 13.449 (53,4%) |
| Classe `anomaly` | 11.743 (46,6%) |
| Valores nulos / duplicados | 0 |

A base traz apenas o rótulo binário `normal` / `anomaly`, **sem o tipo de ataque**.

### Tratamento

- Removidas 2 colunas com variância zero (`num_outbound_cmds`, `is_host_login`).
- Removidas 3 colunas redundantes com correlação de Spearman acima de 0,9 (`srv_serror_rate`, `srv_rerror_rate`, `dst_host_serror_rate`) e `dst_host_rerror_rate`, da mesma família.
- Serviços agrupados nos 10 mais frequentes + `Outros` para as visualizações categóricas.
- **Outliers foram preservados.** Neste contexto o valor extremo não é erro de medição: é o próprio ataque.

---

## Metodologia

### Etapa 1 — Análise descritiva (o que aconteceu?)

- **Univariada:** distribuições, histogramas com transformação `log1p`, tabelas de frequência, identificação de valores extremos pelo critério do IQR.
- **Multivariada:** matriz de correlação de Spearman, pairplot por classe, tabelas cruzadas protocolo × flag, boxplots e comparação de medianas por classe.
- **Testes:** Mann-Whitney (diferença de medianas) e qui-quadrado com V de Cramér (associação entre categóricas e a classe).
- **Perfis de comportamento:** regras sobre métricas de conexão para descrever padrões compatíveis com tipos de ataque.

### Etapa 2 — Análise diagnóstica (por que aconteceu?)

Seguindo os cinco métodos pedidos na disciplina:

| Método | Aplicação |
|---|---|
| **Pareto (80/20)** | Concentração dos ataques por combinação protocolo × flag e por serviço |
| **Correlação** | Spearman para as numéricas, V de Cramér para as categóricas |
| **Regressão** | Regressão logística explicativa com odds ratios, cada fator controlado pelos demais |
| **Ishikawa** | Seis eixos de fatores associados ao efeito "conexão anômala" |
| **5 Porquês** | Cadeia causal com um número por etapa, até a hipótese de causa raiz |

---

## Principais resultados

### Pareto — onde os ataques se concentram

| Combinação | Ataques | % | % acumulado |
|---|---|---|---|
| `tcp × S0` | 6.929 | 59,0% | 59,0% |
| `tcp × REJ` | 1.701 | 14,5% | 73,5% |
| `icmp × SF` | 1.394 | 11,9% | **85,4%** |

Três das doze combinações concentram 85,4% dos ataques. Por serviço, porém, **não há 80/20**: `private` responde por 35,4%, mas são necessários 24 dos 62 serviços para chegar a 80%.

### Separação entre as classes

| Métrica | Normal | Anômalo |
|---|---|---|
| `serror_rate` (mediana) | 0,00 | 1,00 |
| `count` em 2s (mediana) | 4 | 139 |
| `same_srv_rate` (mediana) | 1,00 | 0,08 |
| `logged_in` (média) | 0,709 | 0,035 |
| `src_bytes` | mediana 234 | 78,3% com zero bytes |

Associação entre protocolo/flag e a classe: χ² = 18.845,07, p < 0,001, V de Cramér = 0,86.

### Regressão logística (uso explicativo)

Odds ratio de cada fator, controlado pelos demais. Variáveis contínuas padronizadas.

| Fator | Odds ratio | IC 95% | p |
|---|---|---|---|
| `icmp` | 29,21 | 24,78 – 34,44 | < 0,001 |
| `serror_rate` | 2,64 | 2,22 – 3,15 | < 0,001 |
| `flag_S0` | 1,67 | 1,09 – 2,56 | 0,019 |
| `count` (log) | 1,33 | 1,25 – 1,41 | < 0,001 |
| `flag_REJ` | 1,09 | 0,91 – 1,30 | 0,354 |
| `logged_in` | 0,40 | 0,34 – 0,48 | < 0,001 |
| `src_bytes` (log) | 0,37 | 0,34 – 0,41 | < 0,001 |
| `same_srv_rate` | 0,33 | 0,30 – 0,35 | < 0,001 |

Pseudo-R² de McFadden = 0,68.

Dois achados que só apareceram aqui: o **ICMP é o fator isolado de maior efeito**, apesar do volume pequeno; e a **flag REJ perde o efeito independente** (p = 0,354) depois de controlar as demais variáveis.

### Hipótese de causa raiz

Os dados são compatíveis com **inundação de conexões incompletas (SYN Flood) somada a varredura de portas**, encerradas antes da autenticação.

É uma hipótese apoiada pelas evidências desta base, não uma causa comprovada. **Correlação não implica causalidade.**

---

## Limitações

- Base única, sem data, origem, destino ou identificação da rede. Os percentuais não se generalizam para outras redes ou períodos.
- Sem o tipo de ataque nos rótulos. Os perfis foram criados por regras do grupo e são descritivos; 18,5% dos ataques não se encaixam em nenhum deles.
- Pareto, correlação e regressão mostram associação, não causa.
- Sem modelagem preditiva, sem inspeção de payload e sem auditoria da infraestrutura.

---

## Stack

`Python` · `pandas` · `numpy` · `matplotlib` · `seaborn` · `scipy` · `statsmodels`

## Como executar

**Google Colab** (como o notebook foi desenvolvido)

1. Abra o notebook no Colab.
2. Faça upload de `Train_data.csv` para `/content/`.
3. Execute as células em ordem.

**Local**

```bash
git clone https://github.com/Vitor-neia/analise-intrusao-rede.git
cd analise-intrusao-rede
pip install pandas numpy matplotlib seaborn scipy statsmodels jupyter
jupyter notebook
```

Ajuste o caminho da base na célula de importação:

```python
df = pd.read_csv('data/Train_data.csv')   # no Colab: '/content/Train_data.csv'
```

## Estrutura do repositório

```
.
├── analise-intrusao-rede.ipynb    # notebook com as duas etapas
├── data/
│   └── Train_data.csv             # base analisada
├── docs/
│   └── relatorio_executivo.pdf    # apresentação executiva
└── README.md
```

---

## Equipe

| Integrante | Papel |
|---|---|
| Kahue Dario | Project Manager |
| Vitor Augusto Neias | Analista de dados |
| João Paulo Fortes | Analista de dados |
| Gabriel Amancio | Analista de dados |
| Ana Karolina | Analista de dados |

**Orientação:** Prof. Dr. Sidney Carlos Ferrari
**Instituição:** Faculdade de Tecnologia de Ourinhos (Fatec Ourinhos) — Tecnologia em Ciência de Dados
# Análise Exploratória e Diagnóstica de Intrusão de Rede

Projeto Integrador II — Tecnologia em Ciência de Dados — Fatec Ourinhos

Análise de **25.192 conexões de rede** para responder a duas perguntas: **o que** diferencia o tráfego normal de um ataque e **por que** as conexões anômalas acontecem.

> O escopo é exploratório e diagnóstico. **Não há modelagem preditiva**: a regressão logística é usada apenas para explicar associações, não para prever novas conexões.

---

## Problema

> Como podemos diferenciar o tráfego de uma rede segura (`normal`) de um ataque cibernético (`anomaly`) analisando o comportamento das conexões?

## Hipótese inicial

Ataques se diferenciam do tráfego seguro por concentração em protocolos específicos (como ICMP) e flags de conexão incompletas ou rejeitadas (S0 e REJ), além de altas taxas de erro SYN e taxa de login bem-sucedido quase nula.

**Veredito:** confirmada parcialmente. As flags, o erro SYN e a ausência de login se confirmaram. O ICMP não: 84,2% do tráfego ICMP é anômalo, mas o ICMP responde por apenas 11,9% dos ataques — o volume está no TCP.

---

## Base de dados

| Item | Valor |
|---|---|
| Registros | 25.192 conexões |
| Variáveis originais | 42 |
| Classe `normal` | 13.449 (53,4%) |
| Classe `anomaly` | 11.743 (46,6%) |
| Valores nulos / duplicados | 0 |

A base traz apenas o rótulo binário `normal` / `anomaly`, **sem o tipo de ataque**.

### Tratamento

- Removidas 2 colunas com variância zero (`num_outbound_cmds`, `is_host_login`).
- Removidas 3 colunas redundantes com correlação de Spearman acima de 0,9 (`srv_serror_rate`, `srv_rerror_rate`, `dst_host_serror_rate`) e `dst_host_rerror_rate`, da mesma família.
- Serviços agrupados nos 10 mais frequentes + `Outros` para as visualizações categóricas.
- **Outliers foram preservados.** Neste contexto o valor extremo não é erro de medição: é o próprio ataque.

---

## Metodologia

### Etapa 1 — Análise descritiva (o que aconteceu?)

- **Univariada:** distribuições, histogramas com transformação `log1p`, tabelas de frequência, identificação de valores extremos pelo critério do IQR.
- **Multivariada:** matriz de correlação de Spearman, pairplot por classe, tabelas cruzadas protocolo × flag, boxplots e comparação de medianas por classe.
- **Testes:** Mann-Whitney (diferença de medianas) e qui-quadrado com V de Cramér (associação entre categóricas e a classe).
- **Perfis de comportamento:** regras sobre métricas de conexão para descrever padrões compatíveis com tipos de ataque.

### Etapa 2 — Análise diagnóstica (por que aconteceu?)

Seguindo os cinco métodos pedidos na disciplina:

| Método | Aplicação |
|---|---|
| **Pareto (80/20)** | Concentração dos ataques por combinação protocolo × flag e por serviço |
| **Correlação** | Spearman para as numéricas, V de Cramér para as categóricas |
| **Regressão** | Regressão logística explicativa com odds ratios, cada fator controlado pelos demais |
| **Ishikawa** | Seis eixos de fatores associados ao efeito "conexão anômala" |
| **5 Porquês** | Cadeia causal com um número por etapa, até a hipótese de causa raiz |

---

## Principais resultados

### Pareto — onde os ataques se concentram

| Combinação | Ataques | % | % acumulado |
|---|---|---|---|
| `tcp × S0` | 6.929 | 59,0% | 59,0% |
| `tcp × REJ` | 1.701 | 14,5% | 73,5% |
| `icmp × SF` | 1.394 | 11,9% | **85,4%** |

Três das doze combinações concentram 85,4% dos ataques. Por serviço, porém, **não há 80/20**: `private` responde por 35,4%, mas são necessários 24 dos 62 serviços para chegar a 80%.

### Separação entre as classes

| Métrica | Normal | Anômalo |
|---|---|---|
| `serror_rate` (mediana) | 0,00 | 1,00 |
| `count` em 2s (mediana) | 4 | 139 |
| `same_srv_rate` (mediana) | 1,00 | 0,08 |
| `logged_in` (média) | 0,709 | 0,035 |
| `src_bytes` | mediana 234 | 78,3% com zero bytes |

Associação entre protocolo/flag e a classe: χ² = 18.845,07, p < 0,001, V de Cramér = 0,86.

### Regressão logística (uso explicativo)

Odds ratio de cada fator, controlado pelos demais. Variáveis contínuas padronizadas.

| Fator | Odds ratio | IC 95% | p |
|---|---|---|---|
| `icmp` | 29,21 | 24,78 – 34,44 | < 0,001 |
| `serror_rate` | 2,64 | 2,22 – 3,15 | < 0,001 |
| `flag_S0` | 1,67 | 1,09 – 2,56 | 0,019 |
| `count` (log) | 1,33 | 1,25 – 1,41 | < 0,001 |
| `flag_REJ` | 1,09 | 0,91 – 1,30 | 0,354 |
| `logged_in` | 0,40 | 0,34 – 0,48 | < 0,001 |
| `src_bytes` (log) | 0,37 | 0,34 – 0,41 | < 0,001 |
| `same_srv_rate` | 0,33 | 0,30 – 0,35 | < 0,001 |

Pseudo-R² de McFadden = 0,68.

Dois achados que só apareceram aqui: o **ICMP é o fator isolado de maior efeito**, apesar do volume pequeno; e a **flag REJ perde o efeito independente** (p = 0,354) depois de controlar as demais variáveis.

### Hipótese de causa raiz

Os dados são compatíveis com **inundação de conexões incompletas (SYN Flood) somada a varredura de portas**, encerradas antes da autenticação.

É uma hipótese apoiada pelas evidências desta base, não uma causa comprovada. **Correlação não implica causalidade.**

---

## Limitações

- Base única, sem data, origem, destino ou identificação da rede. Os percentuais não se generalizam para outras redes ou períodos.
- Sem o tipo de ataque nos rótulos. Os perfis foram criados por regras do grupo e são descritivos; 18,5% dos ataques não se encaixam em nenhum deles.
- Pareto, correlação e regressão mostram associação, não causa.
- Sem modelagem preditiva, sem inspeção de payload e sem auditoria da infraestrutura.

---

## Stack

`Python` · `pandas` · `numpy` · `matplotlib` · `seaborn` · `scipy` · `statsmodels`

## Como executar

**Google Colab** (como o notebook foi desenvolvido)

1. Abra o notebook no Colab.
2. Faça upload de `Train_data.csv` para `/content/`.
3. Execute as células em ordem.

**Local**

```bash
git clone https://github.com/Vitor-neia/analise-intrusao-rede.git
cd analise-intrusao-rede
pip install pandas numpy matplotlib seaborn scipy statsmodels jupyter
jupyter notebook
```

Ajuste o caminho da base na célula de importação:

```python
df = pd.read_csv('data/Train_data.csv')   # no Colab: '/content/Train_data.csv'
```

## Estrutura do repositório

```
.
├── analise-intrusao-rede.ipynb    # notebook com as duas etapas
├── data/
│   └── Train_data.csv             # base analisada
├── docs/
│   └── relatorio_executivo.pdf    # apresentação executiva
└── README.md
```

---

## Equipe

| Integrante | Papel |
|---|---|
| Kahue Dario | Project Manager |
| Vitor Augusto Neias | Analista de dados |
| João Paulo Fortes | Analista de dados |
| Gabriel Amancio | Analista de dados |
| Ana Karolina | Analista de dados |

**Orientação:** Prof. Dr. Sidney Carlos Ferrari
**Instituição:** Faculdade de Tecnologia de Ourinhos (Fatec Ourinhos) — Tecnologia em Ciência de Dados
