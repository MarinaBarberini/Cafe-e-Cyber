"""Café e Cyber: widget de alertas para Windows 11. Usa só a biblioteca padrão do Python."""
import html, ipaddress, json, os, queue, random, re, unicodedata, threading, urllib.error, urllib.parse, urllib.request, webbrowser, winsound
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

INTERVALO_MIN = 15
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "SANS ISC": "https://isc.sans.edu/rssfeed.xml",
    "CERT.br": "https://www.cert.br/rss/certbr-rss.xml",
}
AREAS = {
    "SOC": r"ransomware|malware|botnet|phishing|breach\w*|attack\w*|forensic\w*|ataques?|incidentes?",
    "IAM": r"credentials?|passwords?|mfa|oauth|sso|identity|active directory|senhas?",
    "DevSecOps": r"npm|pypi|github|gitlab|ci/cd|supply.chain|docker|containers?",
    "AppSec": r"api|sql injection|xss|wordpress|plugins?|web apps?|application",
    "Blue Team": r"detection|edr|siem|backdoor|malware|defen[sc]\w*",
    "Red Team": r"exploit\w*|proof.of.concept|poc|pentest\w*|privilege escalation|zero.day",
    "Cloud": r"cloud|aws|azure|kubernetes|saas|nuvem",
    "Redes": r"firewalls?|vpn|routers?|fortinet|cisco|palo alto|ivanti|dns|ddos",
    "GRC / LGPD": r"lgpd|gdpr|compliance|regulat\w*|privacy|fines?|privacidade",
    "Threat Intel": r"apt\d*|threat actors?|campaigns?|espionage|hackers?",
    "Vulnerabilidades": r"cve-\d+|vulnerab\w*|zero.day|patch\w*|flaws?|falhas?",
    "OT / ICS": r"ics|scada|plcs?|industrial|critical infrastructure",
}
ARQUIVO_PERFIL = Path.home() / ".radar_ciber.json"
# Preencha com eventos confirmados: ("AAAA-MM-DD", "Nome e local", "link")
EVENTOS = []

CRITICO = r"actively exploited|exploited in|zero.day|ransomware|emergency|exploração ativa"


def baixar(url):
    pedido = urllib.request.Request(url, headers={"User-Agent": "CafeECyber/1.0"})
    with urllib.request.urlopen(pedido, timeout=20) as r:
        return r.read()


EN = {"Bem-vindo! Me diga seu nome\ne selecione as áreas em que trabalha ou tem interesse.":
      "Welcome! Tell me your name\nand pick the areas you work in or care about.",
      "Começar": "Start", "Editar perfil": "Edit profile",
      "Preencha o nome e escolha ao menos uma área.": "Enter your name and pick at least one area.",
      "Principais": "Top stories", "Vulnerabilidades": "Vulnerabilities", "SOC / Incidentes": "SOC / Incidents",
      "Redes": "Networks", "Identidade": "Identity", "GRC / LGPD": "GRC / Privacy", "Eventos": "Events",
      "Evento": "Event", "Atualizar": "Refresh", "No topo": "On top", "Crítico": "Critical", "Alto": "High",
      "Atualizando…": "Updating…", "Nada nesta área por enquanto.": "Nothing in this area yet.",
      "Nenhum evento cadastrado. Adicione na lista EVENTOS do arquivo.":
      "No events yet. Add them to the EVENTOS list in the file."}


def traduzir(texto, destino):
    consulta = urllib.parse.urlencode(dict(client="gtx", sl="auto", tl=destino, dt="t", q=texto))
    resposta = json.loads(baixar("https://translate.googleapis.com/translate_a/single?" + consulta))
    return "".join(parte[0] for parte in resposta[0])


def data_de(texto):
    try:
        try:
            d = parsedate_to_datetime(texto)
        except (TypeError, ValueError):
            d = datetime.fromisoformat(texto.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (AttributeError, TypeError, ValueError):
        return datetime(1970, 1, 1, tzinfo=timezone.utc)


def classificar(titulo, resumo=""):
    texto = f"{titulo} {resumo}".lower()
    areas = [a for a, p in AREAS.items() if re.search(rf"\b(?:{p})\b", texto)]
    if re.search(CRITICO, texto):
        nivel = "Crítico"
    elif re.search(r"\b(critical|crític[ao]|rce|remote code|breach)\b", texto):
        nivel = "Alto"
    else:
        nivel = "Info"
    return nivel, areas


KEV = {}
EPSS = {}


def buscar_epss(itens):
    """Probabilidade de exploração em 30 dias (FIRST)."""
    ids = sorted({c for i in itens for c in cves(i["titulo"] + " " + i.get("resumo", ""))})
    for n in range(0, len(ids), 50):
        dados = json.loads(baixar("https://api.first.org/data/v1/epss?cve=" + ",".join(ids[n:n + 50])))
        EPSS.update({d["cve"]: float(d["epss"]) for d in dados["data"]})


def maior_epss(i):
    return max((EPSS[c] for c in cves(i["titulo"] + " " + i.get("resumo", "")) if c in EPSS), default=None)


CONFIAVEIS = {"nvd.nist.gov": "Base oficial (NIST)", "cert.br": "Oficial (CERT.br)", "isc.sans.edu": "Instituto SANS",
              "bleepingcomputer.com": "Imprensa especializada", "thehackernews.com": "Imprensa especializada"}


def selo(link):
    partes = urllib.parse.urlparse(link)
    host = partes.hostname or ""
    return next((v for d, v in CONFIAVEIS.items()
                 if partes.scheme in ("http", "https") and (host == d or host.endswith("." + d))), None)


def limpar_html(t):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", t or "")).split())


def cves(t):
    return sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", t.upper())))


def ler_kev(dados):
    limite = datetime.now(timezone.utc) - timedelta(days=14)
    for v in json.loads(dados)["vulnerabilities"]:
        KEV[v["cveID"]] = v
        data = data_de(v["dateAdded"])
        if data >= limite:
            titulo = f'{v["cveID"]}: {v["vulnerabilityName"]}'
            resumo = v.get("shortDescription", "")
            areas = classificar(titulo, resumo)[1]
            yield dict(titulo=titulo, resumo=resumo, fonte="CISA KEV", data=data, nivel="Crítico",
                       areas=sorted(set(areas + ["Vulnerabilidades"])),
                       link=f'https://nvd.nist.gov/vuln/detail/{v["cveID"]}')


def ler_rss(fonte, dados):
    for item in ET.fromstring(dados).iter("item"):
        titulo = limpar_html(item.findtext("title"))
        resumo = limpar_html(item.findtext("description"))
        nivel, areas = classificar(titulo, resumo)
        link = item.findtext("link", "").strip()
        if selo(link):  # descarta links fora dos domínios confiáveis
            yield dict(titulo=titulo, resumo=resumo[:500], fonte=fonte, nivel=nivel, areas=areas,
                       data=data_de(item.findtext("pubDate")), link=link)


def coletar():
    itens, falhas = [], []
    for fonte, url in [("CISA KEV", KEV_URL), *FEEDS.items()]:
        try:
            dados = baixar(url)
            itens += list(ler_kev(dados) if url == KEV_URL else ler_rss(fonte, dados))
        except Exception:
            falhas.append(fonte)
    try:
        buscar_epss(itens)
    except Exception:
        falhas.append("EPSS")
    itens.sort(key=lambda i: i["data"], reverse=True)
    return itens, falhas


CORES = {"Crítico": "#c4160a", "Alto": "#b35c00", "Info": "#1f4e9a"}
FUNDO, CARTAO, TEXTO, SUAVE = "#ece9d8", "#ffffff", "#000000", "#555555"
AZUL, PAINEL, FONTE = "#0a55d6", "#d6dff7", "Tahoma"
EN.update({"Bom dia": "Good morning", "Boa tarde": "Good afternoon", "Boa noite": "Good evening",
           "Notícias principais e críticas": "Top and critical news", "Outras áreas": "Areas",
           "Atualizado às": "Updated at", "Sem resposta de": "No response from"})


def saudacao(hora):
    return "Bom dia" if 5 <= hora < 12 else "Boa tarde" if 12 <= hora < 18 else "Boa noite"


# nome: fundo, cartão, texto, texto suave, barra, painel, título, seleção, verde, botão, destaque, forte, fonte, degradê
SKINS = {
    "Windows XP": ("#ece9d8", "#ffffff", "#000000", "#555555", "#0a55d6", "#d6dff7", "#215dc6", "#316ac5",
                   "#3c9d29", "#f5f4ea", "#ffe6a0", "#0a2a6e", "Tahoma", ((50, 140, 250), (5, 74, 192))),
    "XP Oliva": ("#ece9d8", "#ffffff", "#000000", "#555555", "#6b7f3a", "#e6ead0", "#56661f", "#7a8f45",
                 "#4f7f2a", "#f5f4ea", "#ffe6a0", "#3d4a14", "Tahoma", ((170, 190, 110), (98, 116, 50))),
    "Rosa": ("#fbe9f1", "#ffffff", "#2b1020", "#6d4a5c", "#b83274", "#f9d5e6", "#a8205f", "#c2417f",
             "#a8205f", "#fff3f8", "#ffd1e6", "#6b1040", "Tahoma", ((240, 130, 185), (175, 40, 110))),
    "Escuro": ("#1e1f24", "#2a2c33", "#f0f0f0", "#b4b6be", "#30457a", "#23252c", "#9dbbff", "#3f63b5",
               "#2e7d32", "#353844", "#4a5168", "#dbe6ff", "Segoe UI", ((70, 95, 160), (30, 45, 85))),
    "Retrô 80": ("#1a0b2e", "#241042", "#f8f0ff", "#bda8d8", "#8a1c8a", "#1f0e38", "#4ff0ff", "#c2187a",
                 "#007c89", "#321758", "#55207a", "#ffd6f5", "Courier New", ((255, 70, 180), (60, 10, 110))),
    "Gato": ("#f7eee3", "#fffaf3", "#3a2618", "#7a6253", "#8a5a3b", "#f1dfc9", "#8a4b1f", "#a4622f",
             "#7d5a2f", "#fff3e2", "#ffd9a8", "#4a2a12", "Segoe UI", ((214, 160, 110), (128, 80, 48))),
    "Terminal": ("#050805", "#0b110c", "#59ff73", "#3fbf55", "#0d4d1c", "#08160b", "#59ff73", "#146b29",
                 "#146b29", "#0f2414", "#1b4a27", "#9cffac", "Consolas", ((20, 100, 40), (4, 35, 14))),
}


def usar_skin():
    try:
        nome = json.loads(ARQUIVO_PERFIL.read_text(encoding="utf-8")).get("skin")
    except (OSError, ValueError, AttributeError):
        nome = None
    nome = nome if nome in SKINS else "Windows XP"
    chaves = "FUNDO CARTAO TEXTO SUAVE AZUL PAINEL TITULO SEL VERDE BOTAO HOVER FORTE FONTE GRAD".split()
    globals().update(zip(chaves, SKINS[nome]), SKIN=nome)
    escuro = nome in ("Escuro", "Terminal", "Retrô 80")
    CORES.update({"Crítico": "#ff7a70" if escuro else "#c4160a", "Alto": "#ffb648" if escuro else "#b35c00",
                  "Info": "#8fc0ff" if escuro else "#1f4e9a"})


usar_skin()


class Rolagem(tk.Frame):
    def __init__(self, pai, fundo):
        super().__init__(pai, bg=fundo, bd=2, relief="sunken")
        self.tela = tk.Canvas(self, bg=fundo, highlightthickness=0, width=1, height=1)
        barra = ttk.Scrollbar(self, orient="vertical", command=self.tela.yview, style="XP.Vertical.TScrollbar")
        barra.pack(side="right", fill="y")
        self.tela.pack(side="left", fill="both", expand=True)
        self.tela.configure(yscrollcommand=barra.set)
        self.dentro = tk.Frame(self.tela, bg=fundo)
        janela = self.tela.create_window(0, 0, window=self.dentro, anchor="nw")
        self.dentro.bind("<Configure>", lambda e: self.tela.configure(scrollregion=(0, 0, e.width, e.height)))
        self.tela.bind("<Configure>", lambda e: self.tela.itemconfigure(janela, width=e.width))

    def limpar(self):
        for w in self.dentro.winfo_children():
            w.destroy()


def texto_flexivel(pai, **opcoes):
    r = tk.Label(pai, justify="left", anchor="w", wraplength=200, **opcoes)
    r.pack(fill="x", padx=6)
    def ajustar(e):
        largura = max(e.width - 8, 100)
        if abs(int(str(r.cget("wraplength"))) - largura) > 4:
            r.config(wraplength=largura)

    r.bind("<Configure>", ajustar)
    return r


def botao_xp(pai, comando):
    return tk.Button(pai, command=comando, font=(FONTE, 9), bg=BOTAO, activebackground=HOVER,
                     relief="raised", bd=2, padx=8)



# Orientações gerais de boas práticas. Não substituem o aviso oficial do caso.
GUIAS = [
    (r"ransomware", "Isole as máquinas afetadas, preserve evidências e confirme que há backup offline íntegro."),
    (r"phishing", "Bloqueie remetente e URL, redefina senhas expostas, encerre sessões e prefira MFA resistente a phishing."),
    (r"npm|pypi|supply.chain", "Procure o pacote nos lockfiles, remova a versão comprometida e troque os segredos expostos."),
    (r"credential\w*|password\w*|senhas?", "Redefina credenciais, revogue tokens e sessões e revise acessos incomuns."),
    (r"ddos", "Acione o provedor ou CDN e aplique limitação de tráfego."),
    (r"cve-\d+|vulnerab\w*|flaw\w*|zero.day|falhas?", "Verifique no inventário se usa o produto, aplique a correção do fabricante, reduza a exposição e monitore os logs."),
]
CURIOSIDADES = [
    "symbolics.com, registrado em 1985, foi o primeiro domínio .com.",
    "O algoritmo RSA foi criado em 1977 por Rivest, Shamir e Adleman.",
    "O Stuxnet, descoberto em 2010, mirava controladores industriais.",
    "O ILOVEYOU, de 2000, se espalhou por e-mail disfarçado de carta de amor.",
    "A lista de CVEs começou em 1999 e é mantida pela MITRE.",
    "O Conficker, de 2008, infectou milhões de computadores com Windows.",
    "A botnet Mirai, de 2016, tomava câmeras e roteadores com senhas padrão.",
    "A LGPD é a Lei 13.709, de 2018, e entrou em vigor em 2020.",
    "O cadeado do HTTPS indica conexão cifrada, mas não que o site seja honesto.",
    "Tux, o pinguim do Linux, foi desenhado por Larry Ewing em 1996.",
    "Backup que nunca foi restaurado em um teste ainda não é garantia.",
    "O Creeper, de 1971, é considerado um dos primeiros programas que se copiavam pela rede.",
    "Em 1988, o worm de Morris derrubou milhares de computadores da internet.",
    "O WannaCry, de 2017, explorou uma falha que já tinha correção havia cerca de dois meses.",
    "O Log4Shell (CVE-2021-44228) atingiu uma biblioteca Java de registro de logs.",
    "Heartbleed (CVE-2014-0160) era uma falha no OpenSSL que vazava memória do servidor.",
    "O NIST recomenda não forçar troca periódica de senha sem sinal de comprometimento.",
]
EN.update({"Meus produtos": "My products", "Afeta": "Affects",
           "Produtos que você usa, separados por vírgula:": "Products you use, separated by commas:",
           "Seu perfil": "Your profile", "Assistente": "Assistant", "Seu nome": "Your name",
           "Áreas em que trabalha ou tem interesse": "Areas you work in or care about",
           "Oi! Me diga seu nome e marque suas áreas.": "Hi! Tell me your name and pick your areas.",
           "Início": "Home", "Clipadas": "Clipped", "Voltar": "Back", "Pesquisar": "Search", "Resumo": "Summary",
           "Como mitigar": "Mitigation", "Áreas em risco (estimativa)": "Areas at risk (estimate)",
           "Minhas observações": "My notes", "Salvar": "Save", "Abrir notícia original": "Open original article",
           "Fontes": "Sources", "Ação oficial da CISA": "CISA required action",
           "Orientação geral, não específica deste caso": "General guidance, not specific to this case"})

INTRO = [
    ("O Café e Cyber reúne num só lugar os alertas e notícias de cibersegurança.", "normal"),
    ("O que ele faz", "bold"),
    ("• Destaca as notícias principais e críticas.\n• Separa por área, com as suas marcadas.\n"
     "• Mostra detalhes e orientações de mitigação.\n• Pesquisa e filtra por fonte.\n"
     "• Guarda clipes e observações pessoais.\n• Traduz para português ou inglês (opcional).\n• Destaca o que cita os seus produtos.", "normal"),
    ("Por que é útil", "bold"),
    ("Você economiza tempo abrindo menos sites e vê primeiro o que pede atenção, "
     "com link para conferir a fonte.", "normal"),
    ("Protótipo: confirme casos críticos na fonte oficial.", "bold"),
    ("Imaginado por Marina Barberini.", "italic"),
]
EN.update({"Protótipo: confirme casos críticos na fonte oficial.": "Prototype: confirm critical cases at the official source.",
           "Traduzir": "Translate", "Curiosidades": "Fun facts", "Não lidas": "Unread", "Introdução do script": "About this script", "O que ele faz": "What it does", "Por que é útil": "Why it helps",
           INTRO[0][0]: "Café e Cyber brings cybersecurity alerts and news into one place.",
           INTRO[2][0]: "• Highlights top and critical news.\n• Splits by area, with yours marked.\n"
           "• Shows details and mitigation guidance.\n• Searches and filters by source.\n"
           "• Saves clips and personal notes.\n• Translates into Portuguese or English (optional).\n• Highlights news that mention your products.",
           INTRO[4][0]: "You save time by opening fewer sites and see what needs attention first, "
           "with a link to check the source.",
           "Imaginado por Marina Barberini.": "Imagined by Marina Barberini."})


def plano(t):
    return unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode().lower()


def ip_publico(v):
    try:
        return ipaddress.ip_address(v).is_global
    except ValueError:
        return False


def defang(v):
    return v.replace("http", "hxxp").replace(".", "[.]")


def extrair_iocs(bruto):
    """Devolve [(tipo, valor, confirmar)]. Domínios e URLs só quando vêm "desarmados" na fonte."""
    marcado = re.sub(r"\[\.\]|\(\.\)|\[dot\]", "\x01", bruto).replace("[:]", ":").replace("hxxp", "h\x02ttp")
    limpo = marcado.replace("\x01", ".").replace("\x02", "")
    achados = {}
    for m in re.finditer(r"h\x02ttps?://[^\s\"'<>]+", marcado):
        achados[("URL", m[0].replace("\x01", ".").replace("\x02", "").rstrip(".,;)"))] = False
    for m in re.finditer(r"(?<![\w.\x01-])(?:\d{1,3}[.\x01]){3}\d{1,3}(?![\w\x01-]|\.\d)", marcado):
        ip = m[0].replace("\x01", ".")
        if ip_publico(ip):
            achados[("IP", ip)] = "\x01" not in m[0]
    for m in re.finditer(r"(?<![\w\x01.-])(?:[\w-]+[.\x01])+[a-zA-Z]{2,}(?![\w-])", marcado):
        if "\x01" in m[0]:
            achados[("Domínio", m[0].replace("\x01", ".").lower())] = False
    for h in re.findall(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b", limpo):
        achados[("Hash", h.lower())] = False
    for c in cves(limpo):
        achados[("CVE", c)] = False
    return [(t, v, c) for (t, v), c in achados.items()]


def consultar_ioc(tipo, valor, chave):
    """Consulta só quando o usuário clica: InternetDB (IP) e VirusTotal (com chave)."""
    partes = []
    if tipo == "URL":
        valor = urllib.parse.urlparse(valor).hostname or ""
        tipo = "IP" if ip_publico(valor) else "Domínio"
    if tipo == "IP":
        try:
            d = json.loads(baixar(f"https://internetdb.shodan.io/{valor}"))
            partes.append(f'Shodan: portas {d.get("ports") or "-"}; CVEs possíveis {", ".join(d.get("vulns", [])[:6]) or "-"}; '
                          f'tags {", ".join(d.get("tags", [])) or "-"}')
        except urllib.error.HTTPError as e:
            partes.append("Shodan: sem registro" if e.code == 404 else f"Shodan: erro {e.code}")
        except Exception:
            partes.append("Shodan: sem resposta")
    caminho = {"IP": "ip_addresses", "Domínio": "domains", "Hash": "files"}.get(tipo)
    if caminho and chave:
        pedido = urllib.request.Request(f"https://www.virustotal.com/api/v3/{caminho}/{urllib.parse.quote(valor)}",
                                        headers={"x-apikey": chave})
        try:
            with urllib.request.urlopen(pedido, timeout=20) as r:
                e = json.load(r)["data"]["attributes"]["last_analysis_stats"]
            partes.append(f'VirusTotal: {e.get("malicious", 0)} malicioso, {e.get("suspicious", 0)} suspeito, '
                          f'{e.get("harmless", 0)} limpo, {e.get("undetected", 0)} sem detecção')
        except urllib.error.HTTPError as e:
            partes.append({401: "VirusTotal: chave inválida", 404: "VirusTotal: sem registro",
                           429: "VirusTotal: limite de consultas atingido"}.get(e.code, f"VirusTotal: erro {e.code}"))
        except Exception:
            partes.append("VirusTotal: sem resposta")
    elif caminho:
        partes.append("VirusTotal: sem chave (use o botão de abrir no site)")
    return "\n".join(partes) or "Sem consulta para este tipo."


class Radar(tk.Tk):
    memoria = []
    chave_vt = os.environ.get("VT_API_KEY", "")

    def __init__(self):
        super().__init__()
        self.reiniciar = False
        self.fila_ioc, self.consultas, self.iocs_por_link = queue.Queue(), {}, {}
        for opcao, cor in [("*Label.foreground", TEXTO), ("*Button.foreground", TEXTO), ("*Button.background", BOTAO),
                           ("*Checkbutton.foreground", TEXTO), ("*Checkbutton.selectColor", CARTAO),
                           ("*Entry.background", CARTAO), ("*Entry.foreground", TEXTO),
                           ("*Entry.insertBackground", TEXTO)]:
            self.option_add(opcao, cor)
        self.title("Café e Cyber")
        w, h = min(940, self.winfo_screenwidth() - 40), min(660, self.winfo_screenheight() - 100)
        self.normal = f"{w}x{h}+{self.winfo_screenwidth() - w - 16}+16"
        self.geometry(self.normal)
        self.configure(bg=FUNDO)
        self.attributes("-topmost", True)
        estilo = ttk.Style(self)
        estilo.theme_use("clam")
        estilo.configure("XP.Vertical.TScrollbar", background="#c3d3fd", troughcolor="#f3f2ec", arrowcolor="#21448a")
        self.itens, self.vistos, self.fila, self.fila_trad = Radar.memoria, set(), queue.Queue(), queue.Queue()
        self.traducoes, self.falhou, self.traduzindo = {}, set(), False
        self.tela, self.perfil, self.atualizado, self.falhas = None, {}, None, []
        self.rota, self.historico, self.desenhada, self.nota = ("home",), [], None, None
        self.idioma, self.fixo = tk.StringVar(value="Português"), tk.BooleanVar(value=True)
        self.traduzir = tk.BooleanVar(value=True)
        self.curiosidades = tk.BooleanVar(value=True)
        self.topo_azul = tk.Canvas(self, height=56, highlightthickness=0, bg=AZUL)
        self.topo_azul.pack(fill="x")
        self.topo_azul.bind("<Configure>", lambda e: self.saudar())
        barra = tk.Frame(self, bg=FUNDO)
        barra.pack(fill="x", padx=8, pady=6)
        self.botoes = {}
        for chave, acao in [("Início", lambda: self.ir("home")), ("Não lidas", lambda: self.ir("novas")),
                            ("Clipadas", lambda: self.ir("clips")), ("Fontes", self.menu_fontes),
                            ("Meus produtos", self.editar_produtos), ("IOCs", self.colar_iocs), ("Atualizar", self.atualizar), ("Editar perfil", self.boas_vindas)]:
            b = self.botoes[chave] = botao_xp(barra, acao)
            b.pack(side="right" if chave == "Clipadas" else "left", padx=2)
        self.botoes["Início"].config(bg=VERDE, fg="white", font=(FONTE, 9, "bold"))
        seletor = ttk.Combobox(barra, textvariable=self.idioma, state="readonly", width=9,
                               values=["Português", "English"])
        seletor.pack(side="right")
        seletor.bind("<<ComboboxSelected>>", lambda e: self.trocar_idioma())
        self.chave_trad = tk.Checkbutton(barra, variable=self.traduzir, bg=FUNDO, command=self.trocar_idioma)
        self.chave_trad.pack(side="right")
        self.topo = tk.Checkbutton(barra, variable=self.fixo, bg=FUNDO,
                                   command=lambda: (self.attributes("-topmost", self.fixo.get()), self.salvar_perfil()))
        self.topo.pack(side="right")
        linha = tk.Frame(self, bg=FUNDO)
        linha.pack(fill="x", padx=10)
        self.busca = tk.Entry(linha, font=(FONTE, 10), relief="sunken", bd=2)
        self.busca.pack(side="left", fill="x", expand=True)
        self.busca.bind("<Return>", lambda e: self.ir("busca", self.busca.get().strip()))
        self.botoes["Pesquisar"] = botao_xp(linha, lambda: self.ir("busca", self.busca.get().strip()))
        self.botoes["Pesquisar"].pack(side="left", padx=4)
        self.chave_cur = tk.Checkbutton(linha, variable=self.curiosidades, bg=FUNDO,
                                        command=lambda: (self.salvar_perfil(), self.pintar_balao()))
        self.chave_cur.pack(side="left")
        self.status = tk.Label(self, bg=FUNDO, anchor="w", font=(FONTE, 8), bd=1, relief="sunken")
        self.status.pack(side="bottom", fill="x")
        self.corpo = tk.Frame(self, bg=FUNDO)
        self.corpo.pack(fill="both", expand=True, padx=8, pady=8)
        self.area_paginas, self.corpo = self.corpo, None
        self.desenhando, self.titulos_vivos = False, []
        self.colunas = []
        self.bind_all("<MouseWheel>", self.rolar)
        self.fala, self.fala_inicio, self.balao, self.img = random.choice(CURIOSIDADES), datetime.now(), None, None
        self.protocol("WM_DELETE_WINDOW", lambda: (self.guardar_nota(), self.destroy()))
        self.carregar_perfil()
        self.trocar_idioma()
        self.ocupado = False
        self.atualizar()
        self.after(500, self.receber)
        self.after(INTERVALO_MIN * 60000, self.agendar)
        self.after(60000, self.relogio)
        self.after(200, self.animar)

    def carregar_perfil(self):
        try:
            p = json.loads(ARQUIVO_PERFIL.read_text(encoding="utf-8"))
            p["areas"] = [a for a in p.get("areas", []) if a in AREAS]
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self.boas_vindas()
            return
        self.perfil = p
        self.idioma.set(p.get("idioma", "Português"))
        self.fixo.set(p.get("no_topo", True))
        self.traduzir.set(p.get("traduzir", True))
        self.curiosidades.set(p.get("curiosidades", True))
        self.attributes("-topmost", self.fixo.get())
        if not p.get("nome") or not p["areas"]:
            self.boas_vindas()

    def aplicar_perfil(self):
        self.trocar_idioma()

    def trocar_idioma(self):
        self.salvar_perfil()
        self.falhou.clear()
        for chave, b in self.botoes.items():
            b.config(text=self.T(chave))
        self.topo.config(text=self.T("No topo"))
        self.chave_trad.config(text=self.T("Traduzir"))
        self.chave_cur.config(text=self.T("Curiosidades"))
        self.saudar()
        self.mostrar()

    def ir(self, *rota):
        self.historico.append(self.rota)
        self.rota = rota
        self.mostrar()

    def voltar(self):
        self.rota = self.historico.pop() if self.historico else ("home",)
        self.mostrar()

    def editar_produtos(self):
        if self.tela:
            return
        texto = simpledialog.askstring(
            self.T("Meus produtos"), self.T("Produtos que você usa, separados por vírgula:"),
            initialvalue=", ".join(self.perfil.get("produtos", [])), parent=self)
        if texto is None:  # cancelado
            return
        self.perfil["produtos"] = [p.strip() for p in texto.split(",") if p.strip()]
        self.salvar_perfil()
        self.mostrar()

    def afetados(self, i):
        texto = plano(f'{i["titulo"]} {i.get("resumo", "")}')
        return [p for p in self.perfil.get("produtos", [])
                if plano(p) and re.search(rf"(?<!\w){re.escape(plano(p))}(?!\w)", texto)]

    def buscar_iocs(self, i):
        self.status.config(text="Lendo a notícia…")

        def tarefa():
            try:
                pagina = baixar(i["link"]).decode("utf-8", "ignore")
                artigo = re.search(r"(?is)<article\b.*</article>", pagina)
                texto = artigo[0] if artigo else pagina
                texto = re.sub(r"(?is)<(script|style|nav|aside|footer)\b.*?</\1>", " ", texto)
                achados = extrair_iocs(limpar_html(texto))
                self.iocs_por_link[i["link"]] = achados
                self.fila_ioc.put(("artigo", i["titulo"], achados))
            except Exception:
                self.fila_ioc.put(("erro", "", "Não consegui ler a página. Use o botão IOCs e cole o texto."))

        threading.Thread(target=tarefa, daemon=True).start()

    def colar_iocs(self):
        if self.tela:
            return
        texto = simpledialog.askstring("IOCs", "Cole um IP, domínio, hash ou um trecho com IOCs:", parent=self)
        if not texto:
            return
        achados = extrair_iocs(texto)
        if not achados and re.fullmatch(r"(?:[\w-]+\.)+[a-zA-Z]{2,}", texto.strip()):
            achados = [("Domínio", texto.strip().lower(), False)]
        self.ir("iocs", "Consulta manual", achados)

    def pedir_chave(self):
        chave = simpledialog.askstring("VirusTotal", "Cole sua chave de API (não é salva em disco):",
                                       show="*", parent=self)
        if chave:
            Radar.chave_vt = chave.strip()
            self.mostrar()

    def consultar(self, tipo, valor):
        self.consultas[valor] = "Consultando…"
        chave = Radar.chave_vt
        threading.Thread(target=lambda: self.fila_ioc.put(("consulta", valor, consultar_ioc(tipo, valor, chave))),
                         daemon=True).start()
        self.mostrar()

    def copiar_iocs(self, achados):
        linhas = [f"{t};{v if t in ('Hash', 'CVE') else defang(v)}" for t, v, _ in achados]
        self.clipboard_clear()
        self.clipboard_append("\n".join(["tipo;valor", *linhas]))
        self.status.config(text="IOCs copiados.")

    def pagina_iocs(self, pai, achados):
        acoes = tk.Frame(pai, bg=CARTAO)
        acoes.pack(fill="x", padx=6, pady=6)
        for nome, acao in [("Copiar lista", lambda: self.copiar_iocs(achados)),
                           ("Chave VirusTotal ✓" if Radar.chave_vt else "Chave VirusTotal", self.pedir_chave)]:
            b = botao_xp(acoes, acao)
            b.config(text=nome)
            b.pack(side="left", padx=2)
        texto_flexivel(pai, bg=CARTAO, fg=SUAVE, font=(FONTE, 9),
                       text="Extração automática: confirme na fonte antes de bloquear. Verificar envia o indicador a terceiros.")
        if not achados:
            texto_flexivel(pai, bg=CARTAO, text="Nenhum IOC reconhecido.", font=(FONTE, 10))
        for tipo in ("IP", "Domínio", "URL", "Hash", "CVE"):
            grupo = [a for a in achados if a[0] == tipo][:30]
            if grupo:
                tk.Label(pai, text=f"{tipo} ({len(grupo)})", bg=CARTAO, fg=TITULO, font=(FONTE, 11, "bold"),
                         anchor="w").pack(fill="x", padx=6, pady=(10, 2))
            for _, valor, confirmar in grupo:
                q = tk.Frame(pai, bg=CARTAO, bd=2, relief="groove")
                q.pack(fill="x", padx=8, pady=3)
                exibido = valor if tipo in ("Hash", "CVE") else defang(valor)
                texto_flexivel(q, bg=CARTAO, font=("Consolas", 10),
                               text=exibido + ("   (pode não ser um IP: confirme)" if confirmar else ""))
                linha = tk.Frame(q, bg=CARTAO)
                linha.pack(fill="x", padx=4, pady=2)
                if tipo == "CVE":
                    links = [("NVD ↗", f"https://nvd.nist.gov/vuln/detail/{valor}")]
                else:
                    botao_texto = botao_xp(linha, lambda t=tipo, v=valor: self.consultar(t, v))
                    botao_texto.config(text="Verificar")
                    botao_texto.pack(side="left", padx=2)
                    links = [("VirusTotal ↗", "https://www.virustotal.com/gui/search/" + urllib.parse.quote(valor, safe=""))]
                    if tipo == "IP":
                        links.append(("Shodan ↗", f"https://www.shodan.io/host/{valor}"))
                for nome, url in links:
                    b = botao_xp(linha, lambda u=url: webbrowser.open(u))
                    b.config(text=nome)
                    b.pack(side="left", padx=2)
                if valor in self.consultas:
                    texto_flexivel(q, bg=CARTAO, text=self.consultas[valor], font=(FONTE, 9))

    def registrar_novas(self, itens):
        """Devolve o que chegou agora e guarda o que ainda não foi aberto."""
        conhecidas = self.perfil.get("conhecidas", [])
        antigas = set(conhecidas)
        chegaram = [i for i in itens if i["link"] not in antigas]
        if antigas:
            self.perfil["novas"] = (self.perfil.get("novas", []) + [i["link"] for i in chegaram])[-500:]
        self.perfil["conhecidas"] = (conhecidas + [i["link"] for i in chegaram])[-2000:]
        self.salvar_perfil()
        return chegaram

    def marcar_lidas(self, links=None):
        self.perfil["novas"] = [] if links is None else [x for x in self.perfil.get("novas", []) if x not in links]
        self.salvar_perfil()

    def alertar(self, itens):
        alvos = [i for i in itens if i["nivel"] == "Crítico" and self.afetados(i)
                 and i["fonte"] not in self.perfil.get("ocultas", [])]
        if not alvos:
            return
        aviso = tk.Toplevel(self)
        aviso.overrideredirect(True)
        aviso.attributes("-topmost", True)
        x, y = self.winfo_screenwidth() - 380, self.winfo_screenheight() - 210
        aviso.geometry(f"360x140+{x}+{y}")
        aviso.configure(bg=AZUL, padx=2, pady=2)
        tk.Label(aviso, text=f"⚠ {len(alvos)} alerta(s) crítico(s) nos seus produtos", bg=AZUL, fg="white",
                 font=(FONTE, 10, "bold"), anchor="w").pack(fill="x")
        corpo = tk.Label(aviso, text=alvos[0]["titulo"][:160] + "\n\nClique para abrir.", bg="#ffffe1", fg="#000000",
                         wraplength=330, justify="left", font=(FONTE, 9), cursor="hand2")
        corpo.pack(fill="both", expand=True)

        def abrir(e):
            aviso.destroy()
            self.deiconify()
            self.lift()
            if not self.tela:
                self.ir("noticia", alvos[0])

        corpo.bind("<Button-1>", abrir)
        aviso.after(15000, aviso.destroy)

    def exportar(self, itens):
        if not itens:
            self.status.config(text="Clipe alguma notícia antes de exportar.")
            return
        if not messagebox.askokcancel(
                "Antes de exportar",
                "Revise o relatório antes de enviar, porque ele leva suas observações.\n\n"
                "Os IOCs são extraídos automaticamente: confirme na fonte.", parent=self):
            return
        caminho = filedialog.asksaveasfilename(
            parent=self, defaultextension=".html", filetypes=[("Relatório HTML", "*.html")],
            initialfile=f"relatorio_cafe_e_cyber_{datetime.now():%Y-%m-%d}.html")
        if not caminho:
            return
        try:
            Path(caminho).write_text(self.relatorio(itens), encoding="utf-8")
            self.status.config(text="Relatório salvo. Revise antes de enviar.")
        except OSError:
            self.status.config(text="Não consegui salvar o relatório.")

    def relatorio(self, itens):
        x = html.escape
        partes = ['<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Relatório Café e Cyber</title>'
                  '<body style="font-family:Segoe UI,sans-serif;max-width:800px;margin:auto;padding:20px">'
                  f"<h1>Relatório Café e Cyber</h1><p>{datetime.now():%d/%m/%Y %H:%M}. "
                  "Confirme as informações na fonte antes de agir.</p>"]
        for i in itens:
            base = i["titulo"] + " " + i.get("resumo", "")
            partes.append(f'<hr><h2>{x(i["titulo"])}</h2><p>{x(i["nivel"])} | {x(i["fonte"])} | {i["data"]:%d/%m/%Y}</p>'
                          f'<p>{x(i.get("resumo", ""))}</p>')
            for c in cves(base):
                if c in EPSS:
                    partes.append(f"<p>{c}: EPSS {EPSS[c]:.1%}</p>")
                if c in KEV:
                    partes.append(f'<p><b>Ação da CISA ({c}):</b> {x(KEV[c].get("requiredAction", ""))}</p>')
            for nota in self.notas_de(i["link"]):
                partes.append(f"<p><b>Observação ({self.quando_nota(nota)}):</b><br>"
                              f"{x(nota['texto']).replace(chr(10), '<br>')}</p>")
            iocs = self.iocs_por_link.get(i["link"]) or extrair_iocs(base)
            if iocs:
                linhas = "".join(f"<li>{t}: <code>{x(v if t in ('Hash', 'CVE') else defang(v))}</code></li>"
                                 for t, v, _ in iocs)
                partes.append(f"<p><b>IOCs (confirmar):</b></p><ul>{linhas}</ul>")
            if selo(i["link"]):
                partes.append(f'<p><a href="{x(i["link"])}">Fonte original</a></p>')
        return "".join(partes) + "</body></html>"

    def menu_fontes(self):
        menu = tk.Menu(self, tearoff=0)
        ocultas = set(self.perfil.get("ocultas", []))
        for fonte in ["CISA KEV", *FEEDS]:
            def alternar(f=fonte):
                self.perfil["ocultas"] = list(ocultas ^ {f})
                self.salvar_perfil()
                self.mostrar()
            menu.add_command(label=("☐ " if fonte in ocultas else "☑ ") + fonte, command=alternar)
        menu.tk_popup(self.winfo_pointerx(), self.winfo_pointery())

    def tr(self, texto, fonte):
        destino = "en" if self.idioma.get() == "English" else "pt"
        chave = (texto, destino)
        if not texto or not self.traduzir.get() or destino == ("pt" if fonte == "CERT.br" else "en"):
            return texto
        if chave not in self.traducoes and chave not in self.falhou and chave not in self.pendentes:
            self.pendentes.append(chave)
        return self.traducoes.get(chave, texto)

    def clipar(self, i, botao=None):
        clips = self.perfil.setdefault("clips", {})
        if not clips.pop(i["link"], None):
            clips[i["link"]] = dict(i, data=i["data"].isoformat())
        self.salvar_perfil()
        if botao:
            marcada = i["link"] in clips
            botao.config(relief="sunken" if marcada else "flat", bg=HOVER if marcada else CARTAO)
        if self.rota[0] == "clips":
            self.mostrar()

    def notas_de(self, link):
        """Lista de observações da notícia; converte o formato antigo (um texto só)."""
        notas = self.perfil.setdefault("notas", {})
        atual = notas.get(link) or []
        if isinstance(atual, str):
            atual = notas[link] = [{"texto": atual, "quando": self.perfil.get("notas_data", {}).get(link)}]
        return atual

    @staticmethod
    def quando_nota(nota):
        return f'{data_de(nota["quando"]).astimezone():%d/%m/%Y %H:%M}' if nota.get("quando") else "sem data"

    def guardar_nota(self):
        if not self.nota:
            return
        link, campo = self.nota
        texto = campo.get("1.0", "end").strip()
        if not texto:
            return
        self.notas_de(link)
        self.perfil["notas"].setdefault(link, []).append(
            {"texto": texto, "quando": datetime.now(timezone.utc).isoformat()})
        i = self.nota_item  # clipa junto, para a nota não sumir quando a notícia sair do feed
        self.perfil.setdefault("clips", {}).setdefault(link, dict(i, data=i["data"].isoformat()))
        campo.delete("1.0", "end")
        self.salvar_perfil()

    def salvar_nota(self, e=None):
        self.guardar_nota()
        self.mostrar_notas()
        return "break"  # o Enter não cria uma linha nova no campo

    def apagar_nota(self, link, n):
        if messagebox.askyesno("Apagar", "Apagar esta observação?", parent=self):
            self.notas_de(link).pop(n)
            self.salvar_perfil()
            self.mostrar_notas()

    def mostrar_notas(self):
        if not self.nota:
            return
        link = self.nota[0]
        for w in self.registro.winfo_children():
            w.destroy()
        for n, nota in reversed(list(enumerate(self.notas_de(link)))):
            q = tk.Frame(self.registro, bg="#ffffe1", bd=1, relief="solid")
            q.pack(fill="x", padx=8, pady=3)
            tk.Button(q, text="✕", bd=0, bg="#ffffe1", fg="#000000",
                      command=lambda n=n: self.apagar_nota(link, n)).pack(side="right", anchor="n")
            texto_flexivel(q, text=self.quando_nota(nota), bg="#ffffe1", fg="#555555", font=(FONTE, 8, "bold"))
            texto_flexivel(q, text=nota["texto"], bg="#ffffe1", fg="#000000", font=(FONTE, 10))

    def painel(self, coluna, titulo, fundo, peso):
        self.corpo.columnconfigure(coluna, weight=peso, uniform="c")
        tk.Label(self.corpo, text=titulo, bg=AZUL, fg="white", font=(FONTE, 11, "bold"), anchor="w",
                 padx=8, pady=4, width=1).grid(row=0, column=coluna, sticky="ew", padx=4)
        r = Rolagem(self.corpo, fundo)
        r.grid(row=1, column=coluna, sticky="nsew", padx=4)
        self.colunas.append(r)
        return r.dentro

    def lista(self, pai, itens, grande=False):
        for i in itens[:30]:
            q = tk.Frame(pai, bg=CARTAO, bd=2, relief="groove", cursor="hand2")
            q.pack(fill="x", padx=8, pady=9 if grande else 4)
            clipada = i["link"] in self.perfil.get("clips", {})
            pino = tk.Button(q, text="🐾" if SKIN == "Gato" else "📎", bd=1, font=("Segoe UI Emoji", 14),
                      relief="sunken" if clipada else "flat", bg=HOVER if clipada else CARTAO
                      )
            pino.config(command=lambda i=i, b=pino: self.clipar(i, b))
            pino.pack(side="right", anchor="n", padx=4, pady=4)
            miolo = tk.Frame(q, bg=CARTAO)
            miolo.pack(fill="x", pady=8 if grande else 3)
            rot = [texto_flexivel(miolo, text=("● NOVO   " if i["link"] in self.perfil.get("novas", []) else "") + self.T(i["nivel"])
                   + (f"   EPSS {maior_epss(i):.0%}" if maior_epss(i) is not None else "") + (
                       f'   ⚠ {self.T("Afeta")}: {", ".join(self.afetados(i))}' if self.afetados(i) else ""), fg=CORES[i["nivel"]], bg=CARTAO, font=(FONTE, 9, "bold")),
                   texto_flexivel(miolo, text=self.tr(i["titulo"], i["fonte"]), bg=CARTAO, font=(FONTE, 13 if grande else 10)),
                   texto_flexivel(miolo, text=f'{i["fonte"]}, {i["data"].astimezone():%d/%m}', fg=SUAVE, bg=CARTAO, font=(FONTE, 8))]
            self.titulos_vivos.append((rot[1], i["titulo"], i["fonte"]))
            for w in (q, miolo, *rot):
                w.bind("<Button-1>", lambda e, i=i: self.ir("noticia", i))
        if not itens:
            texto_flexivel(pai, text=self.T("Nada nesta área por enquanto."), bg=CARTAO, font=(FONTE, 10))

    def detalhe(self, pai, i):
        self.marcar_lidas({i["link"]})
        def bloco(titulo, texto):
            tk.Label(pai, text=self.T(titulo), bg=CARTAO, fg=TITULO, font=(FONTE, 11, "bold"), anchor="w"
                     ).pack(fill="x", padx=6, pady=(12, 2))
            texto_flexivel(pai, text=texto, bg=CARTAO, font=(FONTE, 10))

        texto_flexivel(pai, text=self.tr(i["titulo"], i["fonte"]), bg=CARTAO, font=(FONTE, 15, "bold"))
        texto_flexivel(pai, text=f'{i["fonte"]} ({selo(i["link"])}), {i["data"].astimezone():%d/%m/%Y}',
                       bg=CARTAO, fg=SUAVE, font=(FONTE, 9))
        if self.afetados(i):
            bloco("Afeta", ", ".join(self.afetados(i)))
        if maior_epss(i) is not None:
            bloco("EPSS", "\n".join(f"{c}: {EPSS[c]:.1%} de probabilidade de exploração nos próximos 30 dias"
                                     for c in cves(i["titulo"] + " " + i.get("resumo", "")) if c in EPSS))
        bloco("Resumo", self.tr(i.get("resumo", ""), i["fonte"]) or "-")
        bloco("Áreas em risco (estimativa)", ", ".join(map(self.T, i["areas"])) or "-")
        ids = cves(i["titulo"] + " " + i.get("resumo", ""))
        oficiais = [c for c in ids if c in KEV]
        for c in oficiais:
            v = KEV[c]
            bloco("Ação oficial da CISA", f'{c} ({v.get("vendorProject", "")} {v.get("product", "")}): '
                  + self.tr(v.get("requiredAction", ""), "CISA KEV"))
        base = f'{i["titulo"]} {i.get("resumo", "")}'.lower()
        guias = [g for p, g in GUIAS if re.search(rf"\b(?:{p})\b", base)]
        bloco("Como mitigar", f'{self.T("Orientação geral, não específica deste caso")}:\n' +
              "\n".join("• " + self.tr(g, "CERT.br") for g in guias) if guias else "-")
        bloco("Minhas observações", "")
        campo = tk.Text(pai, height=5, wrap="word", font=(FONTE, 10), bd=2, relief="sunken", bg="#ffffe1", width=1)
        campo.bind("<Return>", self.salvar_nota)
        campo.bind("<Shift-Return>", lambda e: None)  # Shift+Enter quebra a linha
        campo.pack(fill="x", padx=8)
        self.nota, self.nota_item = (i["link"], campo), i
        texto_flexivel(pai, text="Enter salva. Shift+Enter quebra a linha.", bg=CARTAO, fg=SUAVE, font=(FONTE, 8))
        acoes = tk.Frame(pai, bg=CARTAO)
        acoes.pack(fill="x", padx=6, pady=10)
        extrair = botao_xp(acoes, lambda: self.buscar_iocs(i))
        extrair.config(text="Buscar IOCs")
        extrair.pack(side="left", padx=2)
        for nome, acao in [("Salvar", self.salvar_nota), ("📎", lambda: self.clipar(i)),
                           ("Abrir notícia original", lambda: selo(i["link"]) and webbrowser.open(i["link"]))]:
            b = botao_xp(acoes, acao)
            b.config(text=self.T(nome))
            b.pack(side="left", padx=2)
        self.registro = tk.Frame(pai, bg=CARTAO)
        self.registro.pack(fill="x", pady=(0, 10))
        self.mostrar_notas()

    def mostrar(self):
        if self.desenhando:
            return
        self.desenhando = True
        self.guardar_nota()
        self.nota, self.pendentes, self.titulos_vivos = None, [], []
        pos = self.colunas[0].tela.yview()[0] if self.colunas and self.desenhada == self.rota else 0
        antiga = self.corpo
        self.corpo = tk.Frame(self.area_paginas, bg=FUNDO)
        self.corpo.place(x=0, y=0, relwidth=1, relheight=1)
        self.corpo.lower()
        self.corpo.rowconfigure(1, weight=1)
        self.colunas, self.desenhada = [], self.rota
        visiveis = [i for i in self.itens if i["fonte"] not in self.perfil.get("ocultas", [])]
        nao_lidas = [i for i in visiveis if i["link"] in self.perfil.get("novas", [])]
        self.botoes["Não lidas"].config(text=f'{self.T("Não lidas")} ({len(nao_lidas)})')
        tipo = self.rota[0]
        if tipo == "home":
            principal = self.painel(0, self.T("Notícias principais e críticas"), CARTAO, 3)
            if self.perfil.get("novas"):
                lidas = botao_xp(principal, lambda: (self.marcar_lidas(), self.mostrar()))
                lidas.config(text="Marcar todas como lidas")
                lidas.pack(anchor="e", padx=8, pady=(6, 0))
            self.lista(principal,
                       sorted([i for i in visiveis if i["nivel"] != "Info" or self.afetados(i)],
                              key=lambda i: not self.afetados(i)), grande=True)
            lado = self.painel(1, self.T("Outras áreas"), PAINEL, 2)
            minhas = self.perfil.get("areas", [])
            for a in [*minhas, *(a for a in AREAS if a not in minhas), *(["Eventos"] if EVENTOS else [])]:
                n = sum(a in i["areas"] and i["link"] in self.perfil.get("novas", []) for i in visiveis)
                tk.Button(lado, text=f'{"★ " if a in minhas else ""}{self.T(a)}{f" ({n} novas)" if n else ""}   {"🐾" if SKIN == "Gato" else "▶"}', anchor="w", bg=CARTAO,
                          fg=TITULO, activebackground=HOVER, font=(FONTE, 11, "bold"), bd=2, padx=10, pady=8,
                          command=lambda a=a: self.ir("area", a)).pack(fill="x", padx=8, pady=4)
            self.colunas[0].grid_configure(rowspan=2)
            self.clippy(self.corpo).grid(row=2, column=1, sticky="ew", padx=4, pady=(6, 0))
        elif tipo == "iocs":
            self.pagina_iocs(self.painel(0, f"IOCs: {self.rota[1]}", CARTAO, 1), self.rota[2])
        elif tipo == "noticia":
            self.detalhe(self.painel(0, "Café e Cyber", CARTAO, 1), self.rota[1])
        else:
            if tipo == "clips":
                titulo = "📎 " + self.T("Clipadas")
                sel = [dict(i, data=data_de(i["data"])) for i in self.perfil.get("clips", {}).values()]
            elif tipo == "novas":
                titulo, sel = self.T("Não lidas"), nao_lidas
            elif tipo == "busca":
                t = plano(self.rota[1])
                titulo = f'{self.T("Pesquisar")}: {self.rota[1]}'
                sel = [i for i in visiveis if t in plano(" ".join(
                    [i["titulo"], i.get("resumo", ""), i["fonte"],
                     self.traducoes.get((i["titulo"], "pt"), "")]))]
            else:
                titulo = self.T(self.rota[1])
                sel = [i for i in visiveis if self.rota[1] in i["areas"]]
            pai = self.painel(0, titulo, CARTAO, 1)
            if self.rota[-1] == "Eventos":
                for data, nome, link in sorted(EVENTOS):
                    texto_flexivel(pai, text=f"{data}  {nome}\n{link}", bg=CARTAO, font=(FONTE, 11))
                if not EVENTOS:
                    texto_flexivel(pai, text=self.T("Nenhum evento cadastrado. Adicione na lista EVENTOS do arquivo."), bg=CARTAO)
            else:
                if tipo == "clips":
                    exportar = botao_xp(pai, lambda: self.exportar(sel))
                    exportar.config(text="Exportar relatório")
                    exportar.pack(anchor="e", padx=8, pady=6)
                if tipo == "novas" and sel:
                    todas = botao_xp(pai, lambda: (self.marcar_lidas(), self.mostrar()))
                    todas.config(text="Marcar todas como lidas")
                    todas.pack(anchor="e", padx=8, pady=6)
                self.lista(pai, sel)
        self.update()  # termina o layout antes de mostrar
        if pos:
            self.colunas[0].tela.yview_moveto(pos)
        self.corpo.lift()
        if antiga:
            antiga.destroy()
        self.desenhando = False
        self.pedir_traducao(self.pendentes)
        if self.desenhada != self.rota:  # clique feito durante o desenho
            self.mostrar()

    def receber(self):
        digitando = self.desenhando or self.nota and self.focus_get() is self.nota[1]
        if not digitando and not self.fila_ioc.empty():
            tipo, nome, dado = self.fila_ioc.get()
            if tipo == "artigo":
                self.informar()
                self.ir("iocs", nome, dado)
            elif tipo == "consulta":
                self.consultas[nome] = dado
                if self.rota[0] == "iocs":
                    self.mostrar()
            else:
                self.status.config(text=dado)
        if not digitando and not self.fila_trad.empty():
            feitas, erros = self.fila_trad.get()
            self.traducoes.update(feitas)
            self.falhou |= erros
            self.traduzindo = False
            if self.rota[0] == "noticia":
                self.mostrar()
            else:
                self.pendentes = []
                for rotulo, titulo, fonte in self.titulos_vivos:
                    rotulo.config(text=self.tr(titulo, fonte))
                self.pedir_traducao(self.pendentes)
        if not digitando and not self.fila.empty():
            itens, self.falhas = self.fila.get()
            self.ocupado, self.atualizado = False, datetime.now()
            criticos = {i["link"] for i in itens if i["nivel"] == "Crítico"}
            if self.vistos and criticos - self.vistos:
                winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
            self.vistos |= criticos
            mudou = bool(itens) and {i["link"] for i in itens} != {i["link"] for i in self.itens}
            self.itens = itens or self.itens
            self.alertar(self.registrar_novas(itens))
            self.informar()
            if mudou and self.rota[0] != "noticia":
                self.mostrar()
        self.after(500, self.receber)

    def clippy(self, pai):
        c = tk.Canvas(pai, height=170, width=1, bg=CARTAO, bd=2, relief="sunken", highlightthickness=0)
        if not self.img:
            try:  # imagens embutidas no fim das definições: não dependem de arquivos na pasta
                self.img = tk.PhotoImage(data=MASCOTES.get(SKIN, MASCOTES["Padrão"]))
            except tk.TclError:
                self.img = None
        self.balao = c
        c.bind("<Configure>", lambda e: self.pintar_balao())
        return c

    def pintar_balao(self):
        c = self.balao
        if not c or not c.winfo_exists():
            return
        c.delete("all")
        w = max(c.winfo_width(), 260)
        if self.img:
            c.create_image(w - 6, 168, image=self.img, anchor="se")
        else:
            c.create_text(w - 55, 120, text="📎", font=("Segoe UI Emoji", 40))
        if not self.tela and not self.curiosidades.get():
            return
        idade = (datetime.now() - self.fala_inicio).total_seconds()
        if idade >= 10:
            return
        t = max(0, idade - 8) / 2  # esvaece nos 2 segundos finais
        fundo = [int(CARTAO[n:n + 2], 16) for n in (1, 3, 5)]
        mix = lambda a: "#%02x%02x%02x" % tuple(round(x + (y - x) * t) for x, y in zip(a, fundo))
        d = w - (self.img.width() if self.img else 100) - 34  # balão ao lado do mascote
        pontos = [8, 8, 20, 8, d - 12, 8, d, 8, d, 20, d, 90, d, 110, d + 22, 128, d - 14, 132,
                  d - 30, 150, 20, 150, 8, 150, 8, 138, 8, 20]
        c.create_polygon(pontos, smooth=True, fill=mix((255, 255, 225)), outline=mix((0, 0, 0)))
        c.create_text(18, 78, text=self.fala, width=max(d - 28, 90), anchor="w", fill=mix((0, 0, 0)), font=("Tahoma", 9))

    def animar(self):
        idade = (datetime.now() - self.fala_inicio).total_seconds()
        if idade >= 40:  # fala nova de tempos em tempos
            self.fala, self.fala_inicio = random.choice(CURIOSIDADES), datetime.now()
        if idade >= 40 or 8 <= idade <= 10.5:
            self.pintar_balao()
        self.after(200, self.animar)

    def T(self, texto):
        return EN.get(texto, texto) if self.idioma.get() == "English" else texto

    def salvar_perfil(self):
        if not self.perfil:
            return
        self.perfil.update(idioma=self.idioma.get(), no_topo=self.fixo.get(), traduzir=self.traduzir.get(), curiosidades=self.curiosidades.get())
        try:
            ARQUIVO_PERFIL.write_text(json.dumps(self.perfil, ensure_ascii=False), encoding="utf-8")
        except OSError:
            self.status.config(text="Não consegui salvar o perfil.")

    def boas_vindas(self):
        if self.tela:
            return
        tela = self.tela = tk.Frame(self, bg=FUNDO)
        tela.place(x=0, y=56, relwidth=1, relheight=1, height=-56)  # mantém o topo azul
        tela.columnconfigure(0, weight=3, uniform="l")
        tela.columnconfigure(1, weight=2, uniform="l")
        tela.rowconfigure(1, weight=1)

        def titulo(coluna, texto):
            tk.Label(tela, text=self.T(texto), bg=AZUL, fg="white", font=(FONTE, 11, "bold"), anchor="w",
                     padx=8, pady=4).grid(row=0, column=coluna, sticky="ew", padx=8, pady=(8, 0))

        titulo(0, "Seu perfil")
        titulo(1, "Introdução do script")
        form = tk.Frame(tela, bg=CARTAO, bd=2, relief="sunken")
        form.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))

        def rotulo(texto):
            tk.Label(form, text=self.T(texto), bg=CARTAO, fg=TITULO, font=(FONTE, 11, "bold"),
                     anchor="w").pack(fill="x", padx=14, pady=(14, 4))

        rotulo("Seu nome")
        nome = tk.Entry(form, font=(FONTE, 13), bd=2, relief="sunken")
        nome.insert(0, self.perfil.get("nome", ""))
        nome.pack(fill="x", padx=14)
        nome.focus_set()
        rotulo("Áreas em que trabalha ou tem interesse")
        grade = tk.Frame(form, bg=CARTAO)
        grade.pack(fill="x", padx=10)
        marcadas = set(self.perfil.get("areas", []))

        def bolinha(n, area):
            b = tk.Button(grade, font=(FONTE, 10, "bold"), bd=2, pady=7)

            def pintar():
                ativo = area in marcadas
                b.config(text=("● " if ativo else "○ ") + self.T(area), bg=SEL if ativo else CARTAO,
                         fg="white" if ativo else TITULO, relief="sunken" if ativo else "raised")

            def alternar():
                marcadas.symmetric_difference_update({area})
                pintar()

            b.config(command=alternar)
            b.grid(row=n // 3, column=n % 3, sticky="ew", padx=4, pady=4)
            grade.columnconfigure(n % 3, weight=1, uniform="a")
            pintar()

        for n, area in enumerate(AREAS):
            bolinha(n, area)
        aviso = tk.Label(form, bg=CARTAO, fg=CORES["Crítico"], font=(FONTE, 9))

        def comecar(e=None):
            if not nome.get().strip() or not marcadas:
                aviso.config(text=self.T("Preencha o nome e escolha ao menos uma área."))
                return
            self.perfil.update(nome=nome.get().strip(), areas=[a for a in AREAS if a in marcadas])
            tela.destroy()
            self.tela = None
            self.aplicar_perfil()

        nome.bind("<Return>", comecar)
        comeca = botao_xp(form, comecar)
        comeca.config(text=self.T("Começar") + "  ▶", bg=VERDE, fg="white", font=(FONTE, 12, "bold"), padx=24)
        comeca.pack(pady=(16, 0))
        aviso.pack()
        rotulo("Skin")
        skins = tk.Frame(form, bg=CARTAO)
        skins.pack(fill="x", padx=10)

        def trocar_skin(escolhida):
            self.perfil.update(skin=escolhida, nome=nome.get().strip(),
                               areas=[a for a in AREAS if a in marcadas])
            self.salvar_perfil()
            Radar.memoria, self.reiniciar = self.itens, True
            self.destroy()

        for n, (opcao, cores) in enumerate(SKINS.items()):
            patinha = "🐾 " if opcao == "Gato" else ""
            tk.Button(skins, text=("✓ " if opcao == SKIN else "") + patinha + opcao, bg=cores[4], fg="white",
                      font=(cores[12], 10, "bold"), relief="sunken" if opcao == SKIN else "raised", bd=3, pady=5,
                      command=lambda o=opcao: trocar_skin(o)).grid(row=n // 3, column=n % 3, sticky="ew", padx=4, pady=4)
            skins.columnconfigure(n % 3, weight=1, uniform="s")
        lado = tk.Frame(tela, bg=PAINEL, bd=2, relief="sunken")
        lado.grid(row=1, column=1, sticky="nsew", padx=8, pady=(0, 8))
        self.fala = self.T("Oi! Me diga seu nome e marque suas áreas.")
        self.fala_inicio = datetime.now()
        self.clippy(lado).pack(side="bottom", fill="x", padx=6, pady=6)
        intro = Rolagem(lado, PAINEL)
        intro.pack(side="top", fill="both", expand=True, padx=6, pady=(6, 0))
        for texto, estilo in INTRO:
            texto_flexivel(intro.dentro, text=self.T(texto), bg=PAINEL, fg=FORTE,
                           font=(FONTE, 10, estilo)).pack_configure(pady=3)

    def pedir_traducao(self, pendentes):
        if not pendentes or self.traduzindo:
            return
        self.traduzindo = True

        def tarefa():
            feitas, erros = {}, set()
            for texto, destino in pendentes:
                try:
                    if erros:  # serviço fora do ar: não insiste neste lote
                        raise OSError
                    feitas[texto, destino] = traduzir(texto, destino)
                except Exception:
                    erros.add((texto, destino))
            self.fila_trad.put((feitas, erros))

        threading.Thread(target=tarefa, daemon=True).start()

    def agendar(self):
        self.atualizar()
        self.after(INTERVALO_MIN * 60000, self.agendar)

    def atualizar(self):
        if not self.ocupado:
            self.ocupado = True
            self.falhou.clear()
            self.status.config(text=self.T("Atualizando…"))
            threading.Thread(target=lambda: self.fila.put(coletar()), daemon=True).start()

    def rolar(self, e):
        w = self.winfo_containing(e.x_root, e.y_root)
        while w is not None and not isinstance(w, Rolagem):
            w = w.master
        if w is not None and w.dentro.winfo_height() > w.tela.winfo_height():
            w.tela.yview_scroll(-e.delta // 40, "units")

    def relogio(self):
        self.saudar()
        self.after(60000, self.relogio)

    def saudar(self):
        c = self.topo_azul
        c.delete("all")
        largura = max(c.winfo_width(), 900)
        for y in range(56):  # degradê no estilo Luna
            t = abs(y - 14) / 42
            c.create_line(0, y, largura, y, fill="#%02x%02x%02x" % tuple(round(x + (z - x) * t) for x, z in zip(*GRAD)))
        enfeite = {"Gato": "🐾 🐈 🐾   ", "Retrô 80": "▲ ★ ▲   "}.get(SKIN, "")
        c.create_text(max(c.winfo_width(), 700) - 16, 28, text=enfeite + "☕ Café e Cyber", anchor="e",
                      fill="white", font=(FONTE, 13, "bold"))
        texto = self.T(saudacao(datetime.now().hour))
        if self.perfil.get("nome"):
            texto += f', {self.perfil["nome"]}'
        c.create_text(17, 29, text=texto, anchor="w", fill="#000000", font=("Trebuchet MS", 16, "bold"))
        c.create_text(16, 28, text=texto, anchor="w", fill="white", font=("Trebuchet MS", 16, "bold"))

    def informar(self):
        if not self.atualizado:
            return
        aviso = f'{self.T("Atualizado às")} {self.atualizado:%H:%M}.'
        if self.falhas:
            aviso += f' {self.T("Sem resposta de")}: {", ".join(self.falhas)}.'
        self.status.config(text=aviso)


MASCOTES = {
    "Padrão": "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",
    "Rosa": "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",
    "Terminal": "iVBORw0KGgoAAAANSUhEUgAAAHYAAACMCAYAAACprl1uAAA8aElEQVR42u29ebxdVXn//37WWnvvM9xz55ubm4GEhBACFGQIQSAVQUUQBEWwYh1aFVvtoLa1/VbbEK3+pH5rtdUWHPpVrNYmrbZVoWLbr2lLmQsCQUEgJGQmyR3PtPdea/3+2Puc3ECGm5Dh0i/79TqEO52z9/qsZ/o8z3oe4cV9aUABSf51P5iTlHKv8F4tFfELQYaArvx3Y2AU3Gbv5Wcicp9z6X8CPwOezd9D5a/0xbww8iK+d9Na/CAITrPWX+G9v0pEzjq45/LOex4A/llruTVN0zsBDwSABRwvXUftUvm/A6A/rpTZpJTx+csqZdL85fKXn/Rye/md1s8mRMw3QV/4HK3w0nW0QNVav1JEPzQJlOZegJrKy+V/15z0tztF5DPQ2fucjfTSdYTMRgCglHq7UmYkByHOgfGH+tI68EEQeWMiq1QQT/rZ/cawNP/84MVkul5MaibInCT1bhF1M1DKnabghUiUiFAsFunq6qRYLAp4ba1z3vsUmOO9XOW9+gn4n+af5V8C9vCqXwv6MqXUV4Awd2rMC3lT7z1hGDBjxiALFhzPzJmDaK1J00SSJNXeewvSISKXeS8/Bf9ofi/+JWAPD6g+iqL53vtvA335wr7gexcRwjBkcHCQRYsWMmvWbMrlEtY6ms0GcRyrDFxKIvJqrdVdzrmnXwzgmhcBsAK4NE1vBJmThziH7b6t9SRJE+8dlUoHxWKE1hoR8H4DY2Pj2jlngT7n+FoURRc1m811+cayL0nsoW88q7W+1HtZeaQ2Y7FYYmCgn56eHowxeO9xztFsJjQaDdI0bREWvc7Zhd771fna+ekquWqaS6oHjPf+N4+U4yICSilEhHq9wbPP7mDTpk2MjY0ThgGlUhFjTEsIHKjXgfmVnMXS01kiprM2ScFcACw7XHb1ea52EFAsFrDWsmXLFjZv3sKWLZuJ4wStFc45RKRtEgBRyv+2c9H3oLl+uqpkM42lVXIH5wrw3Yfbtu6WWE2SJGzevJVqdYLt259lYmIC7z1KKUCw1k7ebAnIPJH0Xd7zB/mGk+mmkqdrwN3yOjuVMt8BXnkkgG15xaVSCRGo1xs0m02c2y89bAHx3m/x3l4AtLxkN90WcBrb12AhsGSSVBzWy3tPkiSMjo4xMjJKo1E/EKhtWysis5UyV0zWLi8BO+X7cvPAz2zZtiPxQc45nLM5oHKwG+Ot7M4CvQTsVNYbQClZkC+2e+69eu/xPhPk3Ll5wQBbm071vXSuys8CTpqOazkdgZVJ4A3tc2W1RmuNcwnO2YMGV0Tar1KpxODgDCqVCtYmeH9A6W15yEYp8/PTcS3NNJZYA9K3192oFEopyuUSxWKR4eFh6vU6SpkDOqctMK21ZGwh1GqOUqnEkiUnEccJa9euJU1TRPT+3s9nm4+zJn/9ksQewHzltqvyXFCUUqRpQhw3GB7ehfee008/nb6+XpxL9iu5IoL3njSNKZUKzJw5i9mz59Dd3cX27Vt54IEHGRoaYvnyC9Ba5ZK7f80i4hdNR2CnO0ERTQbFOYv3jp6eHorFIiMjI2zZsplms8mMGTOYmJggjvduJ0UU1iYYozn77HM577yXc/zx8+nq6iRJLA8//DCrV6/mtttu5ayzzmbOnLmsX/80Iia35fvEtx8oA9XpFM9OZ2DVJCdFnLMYo3nVqy5h6dKzKRQK7Nw5zH/+539w9913U6/XiaIizebY84BVSmFtSkdHB5deeilnnXUm5XIH5XKJSqVCX18/y5dfwOtedzm/8zu/zf3338fQ0GwKhTL1ei0nKvZ5dRWLxe56vV6lnV6cHlIxXZ2ngoj6BREWAs57p17/+tdz5ZWvp7e3h+7ubvr7+1i4cAHVapWnnnpqD3W7p6Q7jDG8+tWv5pRTTsY5R7FYoFgsYEyAMQZrLYsWLeSss87iX//139i6dQuFQkSapge616YIt1hrdzGN0nnTWWIFUJmjk7BgwQksXXo21qYcf/wiBgcHSZKYRqPJSSedxCc/+SnuuOM/MSbci121nHPOy3nTm65m3rx5HHfcXEqlEp2dFUQUo6OjjI+Ps23bdmbPns1b3/pWPv3pP6Zeb0xJs3jvC7x0TVliu0XMvxgTeiC56KKL/Fe/+n/8hg3r/Z6X8957/+CDD/q+vj4vorzWgVfK+Oxvxff19fkf/vCHe/y+994//vjj/sEHH/Sjo6Pee+9HRkb82rWP+FWr/tbPmTPXA+332kcRnFfKDBtjzn4RCMr0AlbrDNgPfeiDfnR0xNdqNf9Hf/Rxf/XVb/Rf+tIXvbWpbzbr3nvv3/SmazzggyDyShkfhgUP+HPPfbmv1SZ8msY+jpu+Wq363/u93/Vz5sz2PT29/pxzlvpbb73Ve+99mqb+mWc2+Ne97vI93ms/wI4aY14+jU3btAO2U6ngB0oFHkhaC//pT/9vD/gFCxb4OXPm+o997OPee++ttf5LX/pyW8oAL2I84K+66mqfprs3wMqVH8t/rv2yZef68847z3d1dfvbbru1Lc1f+cpfecAbEx6oynHUGHP+dJPY6Zxo90Da8kUKhYhqtcqtt34fpRQzZszkta99LatWreLOO+9EKcWSJYvR2hCGISecsIilS89iaGgIrRVKQRBEbNmyhc9//vNobdDasGnTRi699DIuuuhiPv7xT1CrVfHes3jxojbVOIWN+FIS4OCA9TYPXXyj0WBsbIyNGzfhvefuu+9i7dpHwHtuv/12vPcsXDCf7u4KxjjGx4fZ8exWhoZm0N/fSb1WRUR46KGHGB0dwXtwzrJx40a++tX/Q6EQsWnTZu67735EJPeWQ7z3U6Erp906Tmdjb70nVipb1PHxcay1xHET77PY9Omn11Or1Xh07cOIwGOPr2Pnrgb4OuPjdWAHrNvE1u0xV111F6997avZuXPnc2Jcw5NPPsWmTVswRjMyMpp9uLUHYp7aEuu91y8BO3U768A3W+TA1q3b6OrqYmhoiA0bNmCMYWxsnGp1HFSRHaOw4qO/ywVn1DllcYXBvgBjIobHNf/9yGZWr/oW5y9/NbNmzcS5FO93Z4WMCWk0avT399HZ2QnA8PAw1qZofSDmaXo6TdNaYoG4taiPP/4zKpUKl1xyCXfddRdaCzaNAZgzQ2DDb/PRX7yL036ug57eiCCoQNCBs0XqTcfj6++jvvUvOGfZO5g15zQ2PP0gYRBircMYTZrCvHnzOfPMM9qfl8XBup0s2I8aDl+ysVOX2BSotYTlgQcepNls8mu/9uv8/PILqNfrJCm8/+qI6876Dj/5rz/l/DM7iAJhZNSzc8QxPmb5/m1b+cpfraevVKXbfYrSxLtZ8dsnEQaKZuxIraPRqFGIAj70oQ/Q2VkhjpusWbNmkg93wDWcdgTFdI27VBaOqItE5DxwdmxsVF944YWcdNJiLr74EnZs38R15z7MH723CGLRYYEwgtSD0hoVBCgVcfyCXnp6NSawdHaWaIw/yjmnrGf5uSHj4ynNpMLik1/OjZ/+HG9+85sQPPfeew+f+MQnaTbjKeZ5/T97739Mu0T1JVV8oFi27r3DmFBGR0f54s03cebSl9PXW+IvPhASb4JtuzzFoqLS7YkBUYIISJ5oUeI5eUknqU1I4gbKVKjVG1x4gePCZWU2bx9iYO6rCbr6Gd21nq074bc+fAMjIyMEQTS5QnFfIZkG1TPdzkdPV2B9zvM28ljSB0bzzb9ZzZJFs3nbsrWMrvs+5d4SpaLDe6EZg4R7f6taLUBUGaUS8FtRyjO+y2XxcPd2ku2fYvyZz1PsOAX7TMic4n+DaNLUcgCBdYD23va/ZGMPTmLHc3AkteIHux1Dw39MbeOtBOUyetKiPw+AlnGWCG0qKFXKfZzskYNAEPE0GgGWXsrFAsY+wYmDP+OWv5zPG17ThfcWPaUVUoMvAXtw+I5nEgthAB++OuDcU8rU0xJGDnRsxoMqIqqD3dm0Ru6TKbzPNoOIpxB5Gonm6WcMz2736NFx3vpKAwhuSkk4OX6SBE8LFmpaZyOcc6OBEZIU9cqfUyw7UXh21NPb6fD7Wj8Bj0NUhDbd7D47lYKvtn0bj8elUCoKI8OWf/j2JsI4YdlpJfyIomSbKCU4Bwf2n/wQMARsYZrkZKe386SZ8N47EF52vCJOQZkDrJkDtKB0JyJRe40940ADIQcL6OhUbNmYcu+PJjiumDBvgaZZa1JSwhPPpDgnaAMtAqrlIU8iLCTz3mWu9/pksFumi2c8nYvZMCLN1EpNK9S8fuWVgFb7E4fMExZlUKajrRS9r4Grggebq/ViWfPgAw3u+eEYc8qWhccF2FyRKgU/XifPWyBr07w81U9ePwt0KiVnvWRjpwhsKjKhlZ9wHrnzMcv2XZZmCqHJbtv57OX3Gp4rvHM4V8fbKjiP0oqOsmKi5rjtnyZ48u4mJwxApUNRa3i8KLRSjI6lrN/mn0dPzJo1i+OPX4gxhuws9B7XK4COthF/iaDYN0GBM50i/moR6Xvwaec2bPWqREqh4JjRrylGoLSAErwITsBlBTWICFolhCbFhIIOoNaIefjHo9z1r8NUYsvieRqlILEaox1GYtJmzKObevnKDxNqDYeIwntPFEVcdNHFLF9+AVEUMTo6Rr1en6yiZ3ivbge3cTqo4+kNLGFBxL5RRM3CO79lIlKLTn8V1EbZvG2c7p6Ark6hVBKighBGQlhURJFGiWAdjNcUW7Y0+OkjO3j4rh1MPDPBiTMVMwcUqQUnmqKuYj1srs7hp2PLcMf/Kk9tHOWZDevaSQDvPbNnz2bx4hOZM2cOs2fPRkQxPDwsaZqmIlIW4Rnv3X9MlYv8f5aggPoEmHEQvPe+s6g5cdlV9MiZrP+3T7FrvMHADMXgDEW5Q9AhWBFS62imnrg6Slq1qCSmZCwLuxRdcwIS52ikQqAcmipb6sezzr2WZukMgoF+5h8/k+t+IeHOO/6jffDZ2pSHH36YRYtOYPbs2cyfP5+ZM2dSKETceeddymeG9+3AX5L1ZTymRyunq8S2Agwtoq4RkYXeW1cud6irr7yMoROWUavuojj2KEkaUGtaaqkwXhfqNXDWU5SEbmkwWLbM6lP092iCSJGkHkQRqZg0tTwev5aNpV+hY+gcBgd76O0KSOOYwZmzuPfee9m+fTvGBABUq1UKhQLz58/HOUcUZY1InnjiCdVo1J1Suk+Ex733/80xLh6fznGsh64AJsJWHKm0JggLVIpC36lvZaS+ifL43XSXy/T1Ojp7hSAQlAcVOyQN8B6s88QJIAoRj4trbIu72RC+A5n5auZ0R0QGEI0oA2Lp7u7miisuZ+3atZPjataufZQTTljIokUnICIkSZrzyZIDKR8C/gaoH0twp7PEemC2iHuPiBpwzvru7i71hje8kVKpgCiBrpPZteHHNHZtp14PqY15qiOO6oijXhUaTaGZKuJUEzc9tWqd0dGEzcnpbOv9IB1zltNXURitKRQrdHV1093dTblcplgssmDBAm677QeMjIzkUuup12sMD++iXC4Txyn33XcfGzY8g0gb2Bki6lnv3Z2T2JGXgJ2kSRzwchH51fyIhxoYmCFve9vbAIgbVcqdfdC1hPFnn6KxazPNZkqjAY1YUW94alXLxHiTsZGYkTHLznQ+o93X4Oe/m/6Z8ygFFlEBnZ1dDAz00d/fR3d3Nx0dHURRyPz5CxgdHWXNmh8RBAHOeURgZGSUp59+mp/+9Kc8/fR6vG83IMlP3vvF3vu/BWrHiomaznWwSsR8QIRzlVKpc1b/3M+dxvXXv4vh4VGstShSSp0zCGaeQyxFGvU69VqVerVBre6oJhE1P5tGxxnY2W8kWvA2uo47j65ygBaLDiK6urraPZ7K5TJhGBIE2bEPrQ1z587lu9/9J4aHd7U9ZBGh0WhQrY7nnLNM1jQWpCdTzf4Hkzbp//M2Nm+Gac4R8W8nK2ozAFdccQUDAzPYuHEjaRqSJAniYnp7e6ks+2XqE6+nProZ25jIdm2hg7A0QFTuI4wKBCrFuwYihqjQQVdnhd6+HiqVTqKoQKtwLqtSNMRxgxNOOIF3vOOdrFy5EmOkfTZIaw3ovdVDtbrdvMt78/eQ3rn7mY6+9zmd4lcH9Ijo20XkbKWUtTbR8+bN595776ZSqbBly2Z27NjBxMQEzjl8fqJdVIAXPemxPIIFb/HOgSjCMKJUKtPd3UlXVxflcokgCPdaKWGtxZiQ9evX86pXvYqnnnoKrYOp1Bq3urL+0Ln0jbkj5Y6mStbTDFQBSiLmqyJysfc4Y7S2NuWzn/0s5513HtYmBEGA9544TknTNF+t7PAVPgWf5C/bbjsQhBEdHR309PTQ19dLb28v5XKZIAj2Wf6ilCJJmvT3D7Bz507WrFmDUnoqVYutFn2LRKh579ccbZUs0whUlUU0+vPey3u89zYIQh3Hda699s1885vfoNW60DnHxMQEO3bsYNeuXdRq9b1xtxmtqLPOa52dFTo7OymVSu3jk1OpZ/LeoZRh27ZtnHXW2WzevGWqJakecN7T8J7XQbrmaJIW00FipZUlUcp8FOS3gCQIAp2msZx44onccsvX6O7uwjnb7ntojMEYkx9qzsDOHJvs9LrWmigq0NXVSX9/X2aHKxWKxaw34lSbkWStEVK6urrZuHETd911J8YEUwE2t7VEIiyPovA7aZqOHS0veTpIbAAkSgW/BP6LgFdKafBKBL71rW/xxje+kThutJpV5pLksdZSr9cZHR1jbGyMWq2GtRYRRRSFVCoVOjsrucoNMebQ9rFzDq0DHnnkIc4+e1neeERNBVzY3VHun5xLr5yU+XH/kyU2H7GiXyfivw7S6vmv0zTmXe96Fx/+8IeJ40beQ1j2ULNKKYIgIAzD/IR6kXK5TGdnhZ6ebnp6spg0DEO0PvRMWtZpBnp6ernnnnt44omfYUyQq3+ZivBYYAl4Dfwbuzuk/48ENu8aas5RSv4WpDNTx0qnacLChQv50pe+RGdnZVLDyr0vujGGKIpyYEt0dGT9JcIwet6GONTLWksYRlSrE3z3u99Da4NzU9aKrUqL8703m8Hdm2uqIwauOragcqJS/DUwI/9aZ+rN8+u//hvMnz+fNE3ymHH/EtWS3iiKcgk1hwXQPVWy5dxzX05PTw9pGh+MFshvRJRS/k9AX5WHROp/ErC5Z1ieoZS5GViU2yGtVJYeW7z4JK6//l35oajpE5FNTEwwf/48li1bhnPuQN1k9hXOdSklXwF9cS6x+n8CsC21JFo3/hi4EGi2GDClMs78ne98J8ViOW+lpw5CotxUHZqDvpIkYXx8jM7OCkuXnv1C1tsCvUrJN4wx5+Rfmxc7sK2w5re8l3fk6ihsqdM0jQnDiMsue+2kA8dTB8pae6D2PYcUNKRpSq1Wa/cyPuOMM9ph0CGo+7xzOoPW+q8Cx7U01osV2Hy3mgu89zdMUkMC5A0vHSefvIQ5c2a3ex5OxWNtSWuSJCRJcqDzNns0yNzbK6/YwNqUer3OyMgIjUajPTdgwYKFzJ4962C6pe41GhCRJSLmJrLWgnI48TBHUQV76OlSauwLIKWWs/TcXzz++AXEcVbmuTcbNlnVtmLZNM2oxRaH22g0CMNwDyKiVbe0ux0ue/y/c36P3sVpmtJsxiRJ0iZGvPc0Gg3mzJlNf38/zzyzEaXUVLjjfUquCJeKmHc7l/7pixFYAyRaj33Yezltb6C2ABgcHKDRqLNlyxZ6enoIguB5AE+W5tYolZaU7is0am0Cay1JkpCmKUmSEMdx/r3dm2NyL2SlpN1CV0QYGxtl/vz5vOpVr+GBBx7cg6HKKiqSqWobmWRzV0D4A4gf5TANj9BHCdQ0CILTneMzZDPp1HMj+0wVW84//zyWLVvG2Ng49Xqder1OHDez/Gveznay2lRKYYwhSbIZOcYYyuXy82jD1u9qrdt05GRastWaL0lS4jgmjmPSNGkD3ZLK1ia64oorePzxx3nooR8TBCFpauno6KBSqeSbJWOnDgBwy4kogh0Cv3oSzzztJVYASVN3vYgMtig2EbB2z5DBe0+93pgkMZ4wDPOKhqgNwN743JaqLBaLaL33DExrM2itCYJgD9XeAiyOY+r1OmNjY0xMTNBo7N5ULfU+PDxCR0cHN998M0888QT3338/xkSMj48zc+ZMTjzxBHbs2Mmzz+7I6cj9ZoTyGQPqjd7LZWC/fzik9khLbMsDXKSU/hjQne9G5Zynq6sLrQ1pmgCeUqnEO9/5TubPn0ehUGBwcJDu7i4KhcJ+Y8bMo05RSlEqlQ6ZNjQm6xFVLpepVCp0dHRQKBTaKjZNLZCp+nq9wYwZM1i6dCl///d/Txw3ARgbGwGE446bR39/PxMTEzSbzQNJrs9uwS/03n/9xaCKNeCUCt4IvK0Vszln6evrY8aMAXbu3JEDk/CWt7yF669/Nx0dHQwODrYX9UCxaet3snKWw/NIWXYooqOj3Aa4NfWjFYrFcYOTTlqCMYbbbruNMIzwXqhWxxkeHqazs4uFCxeQJAkTExP7AzfvkiOzRPRj3ruHXijlqI+wCs47hav3i3AGYJ1zuvXAzzyzgVqtgXOWBQsW8JnP/Anz58+jVCq3w58px1K5rT3sD5E38yqXS5TL5RzQJPegPUoJS5eewx133MFTTz1JGEZApkGefXYbaZqwZMnJaK3YtWtkf0cy89PxfgD83+RCcMjlq0cS2FbecbaIfFRE+rz3PgxDddppP8fOnbvYsmUzQRDinGXlypVceeVVOGfbUncwMeLh5oX3dgVBNutOa92W3DhuMjg4k/7+flavXp3bbVBKCIICIyMjjI6OcOqppwJZ/6j9qWQRmeG9PJgPIj7kqoujAKw+Uyn5IOC89/rEExdJZ2cnDz30EMaEJEmTCy5Yzmc/+1mUYsrExLG6lFIUCgWM0SRJ2m5nf+qpp3L33ffw+OOPEQQhSmkKhaxyo5UvPv3006hWa4yPj7GXdF+rBVIBaIC/dbqqYpUtRHCdCBc752xPT7c+/fTTePjhhxkfn0BEoZTwpS99kcWLF5Mk8bQi/fenHaIowhjdtrs9PX0YY/jud7+LtY5CIave6OzspFwusX37NrQ2LF68mG3btu3PoRIRhoLAf89atnOIRedHklK0QOC9vyivvZVFi05gfLzK1q1bCcMC1sZceumlXHzxxfkghhdPH2cRoVKp0NXVRbFYpNlscOWVV7Jo0SKsTQjDkK6uLgYHBxkYGGBwcJAnnngCay0nnri4HZ7tRdAsyMw0VRdOR6649b7HKcV5zlk6Ozv14OAQjz76aM7FZtXzH/zgb74QWu55NOPRvkqlEl1dXXjvKBaLXH755e3vl8uZR93Z2UlPTy8iwmOPPcbcuXPp6enZ331779UbyKaDTKlM42gBK5kaNq8HKYJz8+fPk9HRUXbs2E4UFUiSJq95zSUsW3Zum4s9JLVg7TEFthUaZSQEXHnlFRSLxZzJys76ZFOjE4rFIs88s4EkSZg377h9JerzySV+OXD85PU81sC2x4OBvNk5S6FQYmBggCeffCJvv5QxTm972y9SLpcPNf3VBvZA2ZyjBS54Tj/9ZZxwwokMD+9ibGyUzZu3sHXrNkZHR/N7Tdm0aRNDQ7OIosK+ThJYkEgpdcl0AlYBXutouQine28ZGpqpqtUaW7duJQhCms2YU045hYsuuiiv2z00UFtZmOkgtdn9JJRKZZYuPZvx8bE8pNvK9u3bGR4epdFoAMLmzZsolbKZP/todN06OHrZpBhXjiWwk3KK9p3OuUjrwA4M9LNp08a81CWLgi699LXMnDmTJEkOWQ23+N0pdgE/CsBmm+vss88EsoPStVqVer1Os9lol60ODw+TpgldXZ0HwmVpoVCYxyHMzz3cwObccHCa91zsvfM9PT0ioti2bRtKaeI4pru7m0suuTSnAt0LWEj3gpyuI3WdcsopgLS7oU++xxZzVavV6ejo2Bdl2mKcKnFsX3EoWB0JiUXEvQWYDWIHB2fI2NgozWajXYt78slLOPfcZTj3wovVphOwLa0xb948ent79jr+tDXgKY5jCoXS/sxQPu3SXXCsw518MD0LRXirc84XCkXp7u6WXbt27fHgy5e/glKp9ILU8GSJnQ72dfLzlUpl5s6du18T4b0jDIP9Feu1OsCexe4CcznawLbJaqXUdaDmgk+7uiramICRkRFENHGcUCgUueiiiw4Lvzsd1bD3lkKhwMyZM9sU5L42wQGcxtYfDoUhC9jL1OujCex8kF9p3URHRwdJktBsNvM4L2XmzCHOOefs3BtWh0VKDsf7HD4HyhGGIb29vXuNVFrapVV1MYWry1p9ysHidThXxIvoXwEZyttK6jCMqNdre+zcM844ne7unn0Wqx0s4zRd1PBu++kJgoBKpbKPe84GSJRKxXY5636ExQIl7/1Jx8LG5u8RLRThV2i3U8/MRK1W20PtnnPOsj1Cg/+JV1bJUdyHDXYUChGFQpHx8XEOsC9zB0otmPz10QJWAKe1/V8gXZNjrlYVYMYQZTvztNNObT/kC7GxLWlt1TtNHxtLrmqDvWLhvaOrqwuAsbGxyR1n9qMJmMPu3Kw6GsBqwAZBcJb3XP3cQNq53arS2pRCocTixYvbu/pwqNHpmr/d1zhxgL6+floj3Q5Q+tNqzNsDdHEQ+Vn1AiVVANLU/yZZodoeLnkYBhQKhba3OHfubAYHZxwKkfI/4moB2N/fx65du6jXa1PdlBWIevbqjR0BYFss08tEeNVktLKTaJoZM2bQ09PT/oO5c+cShoVc/RyeRZpuEtu6lZYJ2tOxSgnDiM7OTrZt2zZVrxigCO6gyi9fqMSilL+YrB++BZT3mX054YSFLFmyhIGBgfYmy0Z+6sOWjWkRANNNFTvnaDSazwPWOcfAwAAiih07dky5jwVZxWJwNCS2lZrTIryMVjsXdjsOPT09FIsF+vp6KRSKuW3pO+yOznQCtrXRst4YtedyNwDMnDmT0dFRxsbGDmYt3CT76o80sBYoek//5F0kAs1mk0cf/Qn33HMvxgQMDGTzhrq6ug4bCM89YDWdnKY0TRkbG2vjIJJpqSAI6evrY8uWzcRx43mbcy+btPVwdZD60YxjZXfsBka3Xp5abZwHHniQjRuf4bjjjgPYa2x3OOzsdIth4zhm167dZabWpnjvGBoawpiAarVKGEa5erZYm+SvdF/mZRTiHQcjsYdaPebzTVHzwoiWrKNd6vwk1aNoNmv85NGfcPbSpXlvwvhg4+wXIz1Bo9FsDyBOkoRyucTixSfR2dnBrl07mTt3LnPnHkeaZum7Wq1OtZodQstaGmVza3cvlGwBdnIQFYsvpCxQA4nBP5GkIuUivPJlAQtmCWM1z4M/czz4BGx4ZiOLTlzI6aefThiGufo8PNLa6gNx7CXXwySzEMdNtm/fDkC5XOL444+n2Wywdu0G4jhpN0HJqig6GBycQW9vD8YEDA+P8LOfPc769U/jvUhe6PfTScKUHGmJzSdgsGbxHH7tE++Jul69VLuOslce2LLD8Tf/4vnELU3uvPtBznzZknaRlzGmfYLtcHigxxJY7x2iAwRBcvdmeGQXw8O7CMOQSqWTp55ax8TE2OTQP7e9Cq0NHR1l5s07jpNPPplTTz2ZRYsWctddd/sHHnhAe+9jEf9IK7o7GKk7pGvFCtSaH+E++jYf/d6bw6vPOy3osVifOJHUQaUMr3iZcNrxAd//zyrPbBlj08b11Bt1zj33vLwB5Qsri2mp9qz9jz4mkqp1SNocJZl4EhePY6Ju7r77x3zjG1+nWOqgVqtRq1XROmjTn5PP+DrnaTTq7Nixg1qtRhhG+dHRMtu3b5N6fWK4WDQ3JonbPikaOWLAyg03oC6rIeefH3x07kx9SdOpJDs+mk1utU6oNeG0BcLCIc3f/d8q27bt4Ac/uJ1NmzZx8cUXUygUiONDq/7Pzs3E7Zk4xwJYJYZtj36V8UffiYx8Ebvrr7E7v0Up/QHzZ4/x0ydg244GgVH7HH6Y9X7MnKhGo0mplGm1kZFhv379Nmk0qnfF8R/8CT9ao9esn/rxykNajVWr0Jdfjn3vmzsu6OqynxajwmJJJAyz1viSzTjCKGGs7jl9Yaam/vW/HSbQ3HPPPTz88MNcdNGr6OrqJo6bh3QKoNVa4GhLrPcWrUN2PHM/j/zjNUQyRhQUiMI6abyRof5dzJxV4K+/3WB43KO0MBUuore3l4GBGcRxg8ceW+cHunfIL16lby888G+3/dLXSFesQK1ZMzXnSR/8QyGnZGlfWdzBTV0VTtGRScslZVQ+bXmP3aiERgxnnyg8/JTlsQ2eUjFi7dq13HHHHSxf/vMMDg6SJPFBqeUWEeCcIwiCowhsRg0qFbDuvlt49me3U6kMESlDIEVEFYmCiP+4M+Xmb2edZvAHdmVLpRL9/X3EccLmzRvZsmWb/OF7Sv4PP1pa1DuoT3njy9W9b/1gOnbKKejVqw8MrtkbcKtXo1i9+3vXnJy90epHs/UE/I9uLPxWueBfW4+dLXd6I/L8+h4PGAVWgTaale/UPLIuZeOOhGKxxJ133slll13KLbfcwnnnnUeSZKM9p9K0q9W+/XD1Sjw4vzH7vKRZQ/AoSRAVZADGGj8hVEezSVxGTy0+sdayZctWbBpTbzRZNDfgimU9susRX+mdKdfNm2EaN8wffP8NT69v5qGunzKw/3cFRoSU/RyVX/VBijNmFN4XGT6VWudKHShjZJ9YeLLpyo3Us2iO4fevs/zq5yCNYwpRkSeffJIrr3w9N910M1dffTVJ0gTslPontrqDH/V8bK5XTdSBc+BdlnrzuWg26+CbmSlqDSA+ELjNZpx1eVVZafYN7+5l/mzFtm3OPbsuSibG/C++5teGbxLh3lXXHLhHhZlsN195Lek3PtTRP2vAn6p0Oj9UFL3G2ZTUCCEwN3VySRRwpsMRFRyloiEw+y9MEyCKoFYVrliuuGOt5a//RRCVEIYFduzYyXXXXccnPvEJPvCBDyCS2c8D2d1WY8yjJbGt2DlNErQpIqaM94LHI1mtA94JceLoKnq6yjBc3T1qab9AaNBK04gdv/e2Tq57TZmxcUcUeVOrii8EJiiE8bnAvddcA5M16j6B9T6b8XfrJ6KLBzvtSufc+R0lj9bZqGvxWQ90EOIUGolzpRDVUVYUigZt5IBpOFFgAg864Nevdtz9KPxsMwQmxZgIax2/8zu/w2OPPcanPnUjfX29z2s+vS/JPVoZmzRNacYxjdo4tSQktnljuRZoXkA8jcRxXL9m7oBm53hKoGWfR+YE0Bqs9SSp4zfeUGHlL3VSrXuQ7GdaebSBqCgnALJ69RQ8dr8qo6n++WOl03uLfLNctOcXii41kU5NwaRBwaSmYFIT6VSFOi2UxPb3atXTHVCuBIRhPurzgC6HEAaCd8KC+YbfeKOnGGbz173PHjsMC3z5y1/myiuvYO3atfkZ2mN/LqfV/KtWqzE6MsKu4RGeffZZqvUUUQrnfTZaXEAhxAl0leFN54cZiZNmvoaSVniT/X9ryHGcODpLik/9cif/33srNK1gnceo3APVQhhpotB0rgB9zaoDm211/7+gRPCRce+plP2MxFPv7Cronl5jerqV6e7WpqtHm56e0PT2GtPbG+rOzpByxRAVFCZQU06aixaiwJM4zRWv0Fx2tse6jMHyPjuHE0VF7rjjv3jd617HP/7jPxIE0R4NtI4VsEmSUK/XmZioUqvWqNerJDYfD41rU+QeTxhqarFwxdKAD76+SCGEJPWk1mMtWAup9SSpJ1Bw5bKIb/xuJ796VZl6orAOjM5m4qqsL5VoYzCB6un9dbTIgUkKffN9+DNqfZWB/uTXikV3fKkc0llBhxFoIygtaJ3NKtdm979Ky0GfkpOW6nSgSsK8bsuPHhCGJ1rgZnVSYRixc+cOvvOdb6OU5oILLsgckGN0+KpFhlSrNer1BmnSRHSB5th64i23090ZUS4FBGHOJnmPTSFuwmnzFecu1nR3KIxWdBSgr6I4YUhz2dKQD15V5O2vKTF3KKTphCBUhEEm3kJL02f/acSuEAX6K/PPbcY/WgMr92djRfDfW1Evi3aVUIuEoYg27Ae0F7awSkNoPVYUSxYbfvmSlJXflD386CRJCILM7n7kIx9h3bp1fO5znyOKwmN8ss7vI4khe4RBShRRUZGmmomqcNJcYfGcgHrsqTU8ooTOstBRUuhQ4xWkXiiGgjGZSpf22wpGeRVbsT2dwfy46S5b+UG+OetmAt6774SAAmhOiNPKp0rv1v9HzKoJKK2InEd3GK66EM5bkqmnyQe8M9ua8cBf/vKXed/73oe1Du+Pfh52ct/GySRMVjYiLVXUJmWUAq2FsCCUywoVGRLRSKTp6AqodBkIDU00DghDRRAK2qjntRUUyYTBGEQFhnIpWPHgX5RnXH89ae4f7cN58sgTw9U6UBXlod3388jF92IyJyMQYcbcgHdf5ikXstHbk4Uxc1o8UVTka1/7GjfeeOOk6RlHmRduk/f57hQBm4J3bQluncdRWtBGMCYDrFBQVCqKjpKmWFQUIkWpIJQKQiFUBIEiCBXGKERlEQSy58YyGtVI8JXO4MRKT8dNn/kQBbkWuy9w1erVqPv+iloaq1HryMjqoyAQ2ggmAVMKWL5Uc+Uyh3N7Su2eeVfDn/3Zn3HfffdhTHSYO4lPTWozcDVIFv551xoKrJhc9qV0plJNIIRGCA2ERoiMUAiFYpT9G4VCVFBEUQauMpLNxd1HuBiFSGwl6e+K3vCGswe+vGrFQIdci/U3twvddgObx7q2lvidNgWX+uz4xZFUd7lK0Ap07OkeCnnHZcJxMyBOckfzOXSbMYYdO3bwrW99Ky/lhKNZidECVkThrKUQFYjj8cw80EqmSTuc0SabPh0WFIWCohAJhYJQjKAYCcWCyqS3oAgihQ4yD3h/NI8oMIYgtirt6ylct3Sx/N2PP1ecI+8leWQFofeTSpXuH87sbGrVljT1JIkVa+WoLJloIcgpubPOinjLK31bYvf1gGvXPpIfojZH1da2gI2TmP6+fh566GG+ecvXicIQZz27jViW+FBaEQQmiz8jRVTQFIqKQlETFTWFkiYqZHPjjckjDNm/DRQBYyCIxNSttn29hUtmzOn+7v039Z196kpibkD7FXnjtDazkvgdjaaQOoe1R2HF8k/QWjCJh6Li7VcEnLnQk6bPl9qWA2Ptbg/gaOHa+uw0Tejr7eWpdU/zv373g2x55gmCsDBptt7uTalEUAHoQBEUNGFRUShoCsXsFYYaEwhaK5TeLelTuQ9joFQQ3bDKljuil82dWfz+I18eeo+sJJWVOO8nLV8zdeONGJ8kXjkLR4UPyBciFIGmZ9b8gN94k1CKPKnb3T+plcHx3nPmmWcQRVG7P/HRutI0ob+/n6eeepL3vf/9bHj6KWbPLGHTNPfUJz1S3mJFZE9HyoQZoWNM9j2t1cGfiJCWRoBiQXRiSU0YzBjoC25a+5WZ3/iXz84YFMGp++/Pb9ybunWS2NRLav3RLSQUCC0kVrj4/JC3v1rwzpIkzfar0ahxwQUX8IEPfADvHVofvVg2SWLK5U5+/OOHecc7foknnngKpSKKOsmSAC177/fwoTIpbKvm3R6zaNnt+cqhaxEUhKEYL9gU8X3d5roek3732x+PFrYZ9tTF3jk1ySk5ugenlAhh7JCK4R2XNVBdS3lq5Dh2bH2SjkoXr3zlK3n/+99PX18faRrnw5eOfHYuSbImIHfffTfXXnstGzZsIAgjbJLQUVQ4B9KW2L2smRw2buf5kpvnHZSI9s75nWM+MUaWFqz5c8NZrTgtKDpvg4ybyLfD0RRaBSbNHKnBWYa3vaLK6dfciCrNIQpNO6TIQD3y99Ya1VIolPjnf/4Bv/zLv8SWLVuIogLNZkKlJFSKgvey9xU/CpvOu5x3Ti028WITFzw77HytaS9VZ93fltkZhdCLDnDGIBlZcVTZukxFxSmdnRUa42v55y/+AmljF846GvUJ0jQ5KqDuHu5Q5Ctf+Sve8pa3sHXrNsKwQGozFq9SFMpRltURBWp37u6I+CG76UyPtxlxk6aQxo5m3VJvOMZriU+SWJLU7VBPvSqLwALFSVEAYagJAsWxomO1EiSOWXBCL83t97Lmbz+ct86JjjhH7JzPz9hEiGg+8pGP8L73/Sqjo2MEQUiSpqhcHHs7oJCT/lpN8mjl8ICZSeRkIMFZsAkkiSeJPY16ysREwvi4Y2Q0YXy8kTqbYJ3crK65Fvfl9xdnlQosDSIoRAZt4FghK0rQeEKVMH9hkXV3fZ17fvBZlA5wNjkijFOrRjmryIj46U9/yuWXX84nP/lJrM1qq9I0nYSZ0FeGyICg0ZPyrIcD1IzV8m1Va1OwsSeJHc2mpVFPqU4kTIyljI57do0mbni00cQlwViVf982En3GCPhv9zQvKIRyutI6jSKltT52J84lzwDpJKWzI2HmTOG/vv2H9Mx6GSed8RoAGs1GlqjWKi98O7SZCK0qR60NhUKJ0dFRVq1axR/8wR+wbds2giDao62fTIqdeyuZdtG5h5tRgXLoq5bncr3LbKdz4KzDWY+1Ls/hOtLEE8eeOBGq9ZSJWprW6zH4NBqd8PePjPOe3/rK2C6z4npKoTHvLRYcgdEEASItstsfG2RFQCtFIRB6uhXDowm3fPrtRCf+Cte++S0sWbI4jy2zGXhZ4K4OeFZ28nizrBguaocz3/nOP3DTTX/J7bffnsXWYeH52kEyLl2rDFhROh+RlveXkEM3AbSdocx+2sSRpg6bOGLrM1uaCHEMzdhRbyauVk+c987U6pZGyte379C//3vfqG9cdQ3aLOkJL1XChbWmd11dYrIBVf6YqWJ8FvpoBYHSFKOUSsXQW9vOX31xJV+75a+5/LLXcuUb3sDP//xywrD4nEVK245Gm2NtZV1UuMfvPvPMM3zve9/n7/5uFf/xH/9JkmTFda3Jls/rgwhYB11loVL0CAqtMpYsYwTloCUUn/HMmQ11JIkljR1x09GMHc2mI46FZiw04pRGkrh6IxFwKk29qsfc00j43+/7y/jvAbfqGvS1q7HGOd4joKz1zqYpaRqhtcsmaqjdOcajLriSJfsLAUTG0l0JeM0yzZ//45P8+Re+wNe+/nUWLjyB888/nwsuuIBTTz2FuXNnUy5XUErnnJq0JTRJUnbs2Ma6dU9zzz33smbNGu677z42bdqUEx4BUVQkSZLdBMA+ro4IOgrgvGTFfofkHPm8YiRLvKSpJWk6mg1Ho2FpNiz1hqfeVFSbqY/j2NWTROG9SlKhEfOgd+qz24bD765cPbbLr0DdAOralVlZqkks59djTxSJ1OopQQDeBRjj0TrL9ovavdBHNQcqWUFXIQTvLL1lx+K5EY9tFKoTEzzwwH/zwAP/zRe+8HkKhRIzZw4yY8YMBgb6qVQqKKVoNmNGRkbYvn07W7duZefOnVi7W8Vmh6UCnPNtUA90lQoQaHAun107iajzZITFXtGebEd95uWmiSNNLHHT0qg76vWUWt1RqwvVumOiUbdxknrvvWkm2jYS/4B36s83/KSx+k/vog4NVl2DZiVu5STjaayjlCS4OEbVa6AlxiYpJhACo1FaoY3K6pxUpiZFeaSdhTkyAXnLJIh4jM640SiAmd2On2zwBEYjyrSbdtTrddate4p16546gCbQGBO2/65VgXgwIWVHIVO9mYOT28XU46xHaYVTHvGy26fzvm2fca2wCmzqSJuWRtPSqFlqtZSJumOiJkzUYl9tJGlqXRBbRZzInfWEv0ri5JaVq5MYYNU16GtW42T184vHjffcEQRq+USdRCmvrRcVx44w8Bhj0RpMkJHY2YhOnXmjWlDKo1qEd0tlixyWVj/e7XYqhN11Tp2lfFFz5t21JU8jMnm0qDwPkueODD0Ujx2gEGSOTpx64gSSpiNNHElsQaRdj73H83jaz+SsJU2y8CVuWGp1x0Q1YaLqmagLY9WmqzVTQIJarB+dqHPTum2Fr39tzeiI9wgXYlb+CHut7Ps0gHHe/9pEzX+rq0OWNGKwzlNvKhdp740RMdpLGCDGWLSxBJMyE0YrRKvcM1R5NsOjVHaodzd7NXWwW3bHpo40STOnIg8BrMvqcwMDsQWVFeHna+f9pPys7Iu/mfTzg2ZxW29iDCQW4tQRxymNhqJeS1Eq24hW7zZf+bTUrEtdK3RJPUmS2dJ6w1GtpoxXYawOo9WGjVOrqw3lU+v/bKImf3rjPzafFprcfD0BkK5cQ3qgOzbv+bPkoc+9m9ekPnyXUvKGyKhFHQVfSoMslaYEZzRpYEQZ7VVoEBM4tHYYDaKzMyqZqlZtyVbao3MVqlRmn6dw1grvHGksxE1LHDviREhsdgIhTiC1uFxQW/MHXkCOpI2XZfeBYpn0Untz6sRDM4FmE2oNR7VuicKMVnSJb5fntjI+mT3Nw5g8Fm3GnnrdUW0kTNSE0ar4sVojTZwPak35Wb3OB/7o28ltgL/5eoLNQ9j3riR57xen9lDGg8iX2QjxyhUr+PjskeC0WoOLRXFxKVI/p8XPKYQoJR6lsFpjlYgYgzIaZZSXwIDWHqVTAkW79jgINCbQBIHOpTyz01lOcc/wIGNaPEkKcTObjx43IY6hEUMzhjjBV5teJRaVa4AYGANfA5pANXtJTDYnLu/E6gMgIps2XSDr2F3IZgJRIjvq8tx0kWN3vwchK/xT5CFPI4FabJmoB0xULaFOEJ/RfYGhPaevlav1NisYT60njh2N2FKtOSbqitGa+Il6I02cC0Zq6ocJ6t03fruxYdU16LUn49+7cmp9J/YANtcWsvoa1DUrcULyIPAg8Cd/+qvhksj7C7XilaUip+L14lLRh1q1t7T13nljIDAorURC40UbIdCeMEgJgpQwVESRxoSGwKi2JOcnmRCkTZ0lcUKjntBseOoxVJswUYfxOr7aQMZr/gnvWRNo/1Sc6nXG+PVa2+3NJqPAONDYFw2dg1qKIjqdo9s53e+9mgl2pvcyB2SuiJ8BzAGGQCYXiXnJCkxoJqh6gtINy1jVUjAGRYKzjmIhe0ajW4exPC5XxTb1NFOfEwyeiXrAaN37aqNu45RgtKa+tHEi/uBf/5DqqlXoa6899AHBz8s5rboGNXAy8uyj+GsneVt//PZooVH+1LDgXhYaORPvTxPN/FIkGOXzo/gOhbgw8N5oL1EgKgigEHoKBU8UQSHUBKHGaDVpV7dUlCWJLc0m1BvCWA2eHRU27xS/aaewc5Ta1l3+7bc+YL/dtl97YSSf8/Xkussp1GBW+qAxB9wspeQk7/0poE4T8aeKULQWTpoNZy8UiiH0V4S+zgI9JaGznFKOMu/d5NpJyBy91rGOZgL1WFNtaMYb1lebDRen6Imau/GP/8l+ZMWK7P5WruQF1bDszzbJqlWo4X9B9bwKN3n3/NarKXf0RgNhaOcFhjOCgDNt6s9WIotKESYw2Tsr5QmNt5FBCgWkFHkpRRnAYf7wWrLYztlMxSWJ0GhCtQHDE7B9VNi0Q9Kd42KeHXX/LrPcq++5B7V+fYuzeW7dwn6Bm2yP5Tnfc+zZ2q4dTkO5H+IhFfAyl7hzZ/XKheecICeVQ2yl5HV3WdFVDOksGcoFR9F4ApNXeUjm+KUWEqtoppJpokZi681YYieqWpcbPvO9+GOrrkGtPRn/QkE9GG9QVmcfKgArP0b6nOXT119ONKPIQhOocwRZDrw8imR2MaAcBKCV96WQtBh6VYrQhQjCIKtKVLn0pR6SBOoNGKsLO8dh27C4HSPC8ATxRM2//rv32x++4hWYNWs43Gke2YvzxF7AVgsG6V88FP5dqeCXB4ZGpUihUvB0RIZSwVAIFJFRmePYAtZl9rWZWurNJG2kziSpcrWU3//C9+MbV6zA5CSDO5wPc9A58RtWIKc8iqwGVq3GPfdUyPVnDZUqc7afozWvDQJ1YTHwpxQjOgLtiULiYuhVYNBRgLRUVprZL6oNGJ2AneOSDo+LTNTRwxP83vfvT2+85hr06tUczaMAslty4eST0Y8+SvzzS8zyckH+NgplyCiflEJUMfS6FHkKgSI0Ksstq93hTjN1LrU+TZEwSWS8aeXDX/xB86ac33WHM+1yWKtwVuRgA0y2z5dfTmme1RdFgVwVBf7SUlFmRRpQuMB4p7UXcUhskSTGV2Px4zVx1SbBWBVbjVnxvXvTT+SLe8xnslwDejXYi5aY5WEkfxoGnKWVYJS3kfGEBgLjJS9C9JJ3MwAxiCZJ/CONmN/9+r/Ht65YgbnhBqwc5lLuI3dExyM3XIjeshgZGsK27Ma7LuK0MAwvDYx/k1L+7Chs7WhIXOYZN5LMG24k/r/qTT592/32H/LFPKy7+nCAe95iZpUK4ds07p2BkZPCQLJcsWRmRlTmR4AncWzX8OVaqr/47Tsb63OTYo/EMx0VVn/FCtSWLeihIfzKlZltvPws+ruK+vQw4qLUybIkdcd7j0mcbMXzQDPlBzurds1dj7IrV7/TBtTWNdnWv+JkZkYmPFu0vEJ5dwYwT5QvasWzWqm1ovyPqk31o9sfaD4BsOIVmJWH309oX/8/Ry5dra9G9xoAAAAASUVORK5CYII=",
    "Gato": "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",
}


if __name__ == "__main__":
    while True:  # reabre a janela quando a skin muda
        usar_skin()
        app = Radar()
        app.mainloop()
        if not app.reiniciar:
            break
