"""Radar Ciber: widget de alertas para Windows 11. Usa só a biblioteca padrão do Python."""
import html, json, queue, random, re, unicodedata, threading, urllib.parse, urllib.request, webbrowser, winsound
import tkinter as tk
from tkinter import simpledialog, ttk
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
    pedido = urllib.request.Request(url, headers={"User-Agent": "RadarCiber/1.0"})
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
    escuro = nome in ("Escuro", "Terminal")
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
    ("O Radar Ciber reúne num só lugar os alertas e notícias de cibersegurança.", "normal"),
    ("O que ele faz", "bold"),
    ("• Destaca as notícias principais e críticas.\n• Separa por área, com as suas marcadas.\n"
     "• Mostra detalhes e orientações de mitigação.\n• Pesquisa e filtra por fonte.\n"
     "• Guarda clipes e observações pessoais.\n• Traduz títulos para português ou inglês.", "normal"),
    ("Por que é útil", "bold"),
    ("Você economiza tempo abrindo menos sites e vê primeiro o que pede atenção, "
     "com link para conferir a fonte.", "normal"),
    ("Imaginado por Marina Barberini.", "italic"),
]
EN.update({"Introdução do script": "About this script", "O que ele faz": "What it does", "Por que é útil": "Why it helps",
           INTRO[0][0]: "Radar Ciber brings cybersecurity alerts and news into one place.",
           INTRO[2][0]: "• Highlights top and critical news.\n• Splits by area, with yours marked.\n"
           "• Shows details and mitigation guidance.\n• Searches and filters by source.\n"
           "• Saves clips and personal notes.\n• Translates headlines into Portuguese or English.",
           INTRO[4][0]: "You save time by opening fewer sites and see what needs attention first, "
           "with a link to check the source.",
           "Imaginado por Marina Barberini.": "Imagined by Marina Barberini."})


def plano(t):
    return unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode().lower()


class Radar(tk.Tk):
    memoria = []

    def __init__(self):
        super().__init__()
        self.reiniciar = False
        for opcao, cor in [("*Label.foreground", TEXTO), ("*Button.foreground", TEXTO), ("*Button.background", BOTAO),
                           ("*Checkbutton.foreground", TEXTO), ("*Checkbutton.selectColor", CARTAO),
                           ("*Entry.background", CARTAO), ("*Entry.foreground", TEXTO),
                           ("*Entry.insertBackground", TEXTO)]:
            self.option_add(opcao, cor)
        self.title("Radar Ciber")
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
        self.topo_azul = tk.Canvas(self, height=56, highlightthickness=0, bg=AZUL)
        self.topo_azul.pack(fill="x")
        self.topo_azul.bind("<Configure>", lambda e: self.saudar())
        barra = tk.Frame(self, bg=FUNDO)
        barra.pack(fill="x", padx=8, pady=6)
        self.botoes = {}
        for chave, acao in [("Início", lambda: self.ir("home")),
                            ("Clipadas", lambda: self.ir("clips")), ("Fontes", self.menu_fontes),
                            ("Meus produtos", self.editar_produtos), ("Atualizar", self.atualizar), ("Editar perfil", self.boas_vindas)]:
            b = self.botoes[chave] = botao_xp(barra, acao)
            b.pack(side="right" if chave == "Clipadas" else "left", padx=2)
        self.botoes["Início"].config(bg=VERDE, fg="white", font=(FONTE, 9, "bold"))
        seletor = ttk.Combobox(barra, textvariable=self.idioma, state="readonly", width=9,
                               values=["Português", "English"])
        seletor.pack(side="right")
        seletor.bind("<<ComboboxSelected>>", lambda e: self.trocar_idioma())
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
        if not texto or destino == ("pt" if fonte == "CERT.br" else "en"):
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

    def guardar_nota(self):
        if self.nota:
            link, campo = self.nota
            self.perfil.setdefault("notas", {})[link] = campo.get("1.0", "end").strip()
            self.salvar_perfil()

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
            pino = tk.Button(q, text="📎", bd=1, font=("Segoe UI Emoji", 14),
                      relief="sunken" if clipada else "flat", bg=HOVER if clipada else CARTAO
                      )
            pino.config(command=lambda i=i, b=pino: self.clipar(i, b))
            pino.pack(side="right", anchor="n", padx=4, pady=4)
            miolo = tk.Frame(q, bg=CARTAO)
            miolo.pack(fill="x", pady=8 if grande else 3)
            rot = [texto_flexivel(miolo, text=self.T(i["nivel"]) + (
                       f'   ⚠ {self.T("Afeta")}: {", ".join(self.afetados(i))}' if self.afetados(i) else ""), fg=CORES[i["nivel"]], bg=CARTAO, font=(FONTE, 9, "bold")),
                   texto_flexivel(miolo, text=self.tr(i["titulo"], i["fonte"]), bg=CARTAO, font=(FONTE, 13 if grande else 10)),
                   texto_flexivel(miolo, text=f'{i["fonte"]}, {i["data"].astimezone():%d/%m}', fg=SUAVE, bg=CARTAO, font=(FONTE, 8))]
            self.titulos_vivos.append((rot[1], i["titulo"], i["fonte"]))
            for w in (q, miolo, *rot):
                w.bind("<Button-1>", lambda e, i=i: self.ir("noticia", i))
        if not itens:
            texto_flexivel(pai, text=self.T("Nada nesta área por enquanto."), bg=CARTAO, font=(FONTE, 10))

    def detalhe(self, pai, i):
        def bloco(titulo, texto):
            tk.Label(pai, text=self.T(titulo), bg=CARTAO, fg=TITULO, font=(FONTE, 11, "bold"), anchor="w"
                     ).pack(fill="x", padx=6, pady=(12, 2))
            texto_flexivel(pai, text=texto, bg=CARTAO, font=(FONTE, 10))

        texto_flexivel(pai, text=self.tr(i["titulo"], i["fonte"]), bg=CARTAO, font=(FONTE, 15, "bold"))
        texto_flexivel(pai, text=f'{i["fonte"]} ({selo(i["link"])}), {i["data"].astimezone():%d/%m/%Y}',
                       bg=CARTAO, fg=SUAVE, font=(FONTE, 9))
        if self.afetados(i):
            bloco("Afeta", ", ".join(self.afetados(i)))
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
        campo.insert("1.0", self.perfil.get("notas", {}).get(i["link"], ""))
        campo.pack(fill="x", padx=8)
        self.nota = (i["link"], campo)
        acoes = tk.Frame(pai, bg=CARTAO)
        acoes.pack(fill="x", padx=6, pady=10)
        for nome, acao in [("Salvar", self.guardar_nota), ("📎", lambda: self.clipar(i)),
                           ("Abrir notícia original", lambda: selo(i["link"]) and webbrowser.open(i["link"]))]:
            b = botao_xp(acoes, acao)
            b.config(text=self.T(nome))
            b.pack(side="left", padx=2)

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
        tipo = self.rota[0]
        if tipo == "home":
            self.lista(self.painel(0, self.T("Notícias principais e críticas"), CARTAO, 3),
                       sorted([i for i in visiveis if i["nivel"] != "Info" or self.afetados(i)],
                              key=lambda i: not self.afetados(i)), grande=True)
            lado = self.painel(1, self.T("Outras áreas"), PAINEL, 2)
            minhas = self.perfil.get("areas", [])
            for a in [*minhas, *(a for a in AREAS if a not in minhas), "Eventos"]:
                tk.Button(lado, text=f'{"★ " if a in minhas else ""}{self.T(a)}   ▶', anchor="w", bg=CARTAO,
                          fg=TITULO, activebackground=HOVER, font=(FONTE, 11, "bold"), bd=2, padx=10, pady=8,
                          command=lambda a=a: self.ir("area", a)).pack(fill="x", padx=8, pady=4)
            self.colunas[0].grid_configure(rowspan=2)
            self.clippy(self.corpo).grid(row=2, column=1, sticky="ew", padx=4, pady=(6, 0))
        elif tipo == "noticia":
            self.detalhe(self.painel(0, "Radar Ciber", CARTAO, 1), self.rota[1])
        else:
            if tipo == "clips":
                titulo = "📎 " + self.T("Clipadas")
                sel = [dict(i, data=data_de(i["data"])) for i in self.perfil.get("clips", {}).values()]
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
            self.informar()
            if mudou and self.rota[0] != "noticia":
                self.mostrar()
        self.after(500, self.receber)

    def clippy(self, pai):
        c = tk.Canvas(pai, height=170, width=1, bg=CARTAO, bd=2, relief="sunken", highlightthickness=0)
        if not self.img:
            for nome in ("clippy.png", "mascote.png"):  # imagem na mesma pasta do script
                try:
                    img = tk.PhotoImage(file=str(Path(__file__).with_name(nome)))
                    f = max(1, -(-img.height() // 150))
                    self.img = img.subsample(f, f)
                    break
                except Exception:
                    pass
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
            c.create_image(w - 8, 168, image=self.img, anchor="se")
        else:
            c.create_text(w - 55, 120, text="📎", font=("Segoe UI Emoji", 40))
        idade = (datetime.now() - self.fala_inicio).total_seconds()
        if idade >= 10:
            return
        t = max(0, idade - 8) / 2  # esvaece nos 2 segundos finais
        fundo = [int(CARTAO[n:n + 2], 16) for n in (1, 3, 5)]
        mix = lambda a: "#%02x%02x%02x" % tuple(round(x + (y - x) * t) for x, y in zip(a, fundo))
        d = w - 135  # borda direita do balão
        pontos = [8, 8, 20, 8, d - 12, 8, d, 8, d, 20, d, 90, d, 110, d + 22, 128, d - 14, 132,
                  d - 30, 150, 20, 150, 8, 150, 8, 138, 8, 20]
        c.create_polygon(pontos, smooth=True, fill=mix((255, 255, 225)), outline=mix((0, 0, 0)))
        c.create_text(20, 75, text=self.fala, width=max(d - 30, 90), anchor="w", fill=mix((0, 0, 0)), font=(FONTE, 9))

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
        self.perfil.update(idioma=self.idioma.get(), no_topo=self.fixo.get())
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
            tk.Button(skins, text=("✓ " if opcao == SKIN else "") + opcao, bg=cores[4], fg="white",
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


if __name__ == "__main__":
    while True:  # reabre a janela quando a skin muda
        usar_skin()
        app = Radar()
        app.mainloop()
        if not app.reiniciar:
            break
