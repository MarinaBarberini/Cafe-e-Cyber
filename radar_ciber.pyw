"""Radar Ciber: widget de alertas para Windows 11. Usa só a biblioteca padrão do Python."""
import html, json, queue, re, threading, urllib.parse, urllib.request, webbrowser, winsound
import tkinter as tk
from tkinter import ttk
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


def ler_kev(dados):
    limite = datetime.now(timezone.utc) - timedelta(days=14)
    for v in json.loads(dados)["vulnerabilities"]:
        data = data_de(v["dateAdded"])
        if data >= limite:
            titulo = f'{v["cveID"]}: {v["vulnerabilityName"]}'
            areas = classificar(titulo, v.get("shortDescription", ""))[1]
            yield dict(titulo=titulo, fonte="CISA KEV", data=data, nivel="Crítico",
                       areas=list(set(areas + ["Vulnerabilidades"])),
                       link=f'https://nvd.nist.gov/vuln/detail/{v["cveID"]}')


def ler_rss(fonte, dados):
    for item in ET.fromstring(dados).iter("item"):
        titulo = html.unescape(item.findtext("title", "")).strip()
        nivel, areas = classificar(titulo, item.findtext("description", ""))
        yield dict(titulo=titulo, fonte=fonte, nivel=nivel, areas=areas,
                   data=data_de(item.findtext("pubDate")), link=item.findtext("link", "").strip())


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
    r.bind("<Configure>", lambda e: r.config(wraplength=max(e.width - 8, 100)))
    return r


def botao_xp(pai, comando):
    return tk.Button(pai, command=comando, font=(FONTE, 9), bg="#f5f4ea", activebackground="#ffe6a0",
                     relief="raised", bd=2, padx=8)


class Radar(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Radar Ciber")
        largura = min(900, self.winfo_screenwidth() - 40)
        altura = min(640, self.winfo_screenheight() - 100)
        self.normal = f"{largura}x{altura}+{self.winfo_screenwidth() - largura - 16}+16"
        self.geometry(self.normal)
        self.configure(bg=FUNDO)
        self.attributes("-topmost", True)
        estilo = ttk.Style(self)
        estilo.theme_use("clam")
        estilo.configure("XP.Vertical.TScrollbar", background="#c3d3fd", troughcolor="#f3f2ec",
                         arrowcolor="#21448a", bordercolor="#9cb4e8", lightcolor="#ffffff", darkcolor="#9cb4e8")

        self.itens, self.vistos, self.fila = [], set(), queue.Queue()
        self.traducoes, self.falhou, self.traduzindo = {}, set(), False
        self.fila_trad = queue.Queue()
        self.tela, self.perfil, self.aberta, self.atualizado, self.falhas = None, {}, None, None, []
        self.idioma = tk.StringVar(value="Português")
        self.fixo = tk.BooleanVar(value=True)

        self.topo_azul = tk.Canvas(self, height=56, highlightthickness=0, bg=AZUL)
        self.topo_azul.pack(fill="x")
        self.topo_azul.bind("<Configure>", lambda e: self.saudar())

        barra = tk.Frame(self, bg=FUNDO)
        barra.pack(fill="x", padx=8, pady=6)
        seletor = ttk.Combobox(barra, textvariable=self.idioma, state="readonly", width=10,
                               values=["Português", "English"])
        seletor.pack(side="left")
        seletor.bind("<<ComboboxSelected>>", lambda e: self.trocar_idioma())
        self.topo = tk.Checkbutton(
            barra, variable=self.fixo, bg=FUNDO, font=(FONTE, 9),
            command=lambda: (self.attributes("-topmost", self.fixo.get()), self.salvar_perfil()))
        self.topo.pack(side="left", padx=8)
        self.editar = botao_xp(barra, self.boas_vindas)
        self.editar.pack(side="right")
        self.botao = botao_xp(barra, self.atualizar)
        self.botao.pack(side="right", padx=6)

        self.status = tk.Label(self, bg=FUNDO, anchor="w", font=(FONTE, 8), bd=1, relief="sunken")
        self.status.pack(side="bottom", fill="x")
        corpo = tk.Frame(self, bg=FUNDO)
        corpo.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        corpo.rowconfigure(1, weight=1)
        corpo.columnconfigure(0, weight=3, uniform="c")
        corpo.columnconfigure(1, weight=2, uniform="c")
        self.titulos, colunas = [], []
        for n, fundo in enumerate([CARTAO, PAINEL]):
            titulo = tk.Label(corpo, bg=AZUL, fg="white", font=(FONTE, 10, "bold"), anchor="w", padx=8, pady=4)
            titulo.grid(row=0, column=n, sticky="ew", padx=4)
            coluna = Rolagem(corpo, fundo)
            coluna.grid(row=1, column=n, sticky="nsew", padx=4)
            self.titulos.append(titulo)
            colunas.append(coluna)
        self.principal, self.lateral = colunas
        self.bind_all("<MouseWheel>", self.rolar)

        self.trocar_idioma()
        self.carregar_perfil()
        self.ocupado = False
        self.atualizar()
        self.after(500, self.receber)
        self.after(INTERVALO_MIN * 60000, self.agendar)
        self.after(60000, self.relogio)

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
            c.create_line(0, y, largura, y, fill=f"#{int(50 - 45 * t):02x}{int(140 - 66 * t):02x}{int(250 - 58 * t):02x}")
        texto = self.T(saudacao(datetime.now().hour))
        if self.perfil:
            texto += f', {self.perfil["nome"]}'
        c.create_text(17, 29, text=texto, anchor="w", fill="#0a2a6e", font=("Trebuchet MS", 16, "bold"))
        c.create_text(16, 28, text=texto, anchor="w", fill="white", font=("Trebuchet MS", 16, "bold"))

    def aplicar_perfil(self):
        self.aberta = None
        self.trocar_idioma()

    def trocar_idioma(self):
        self.salvar_perfil()
        self.falhou.clear()
        self.editar.config(text=self.T("Editar perfil"))
        self.botao.config(text=self.T("Atualizar"))
        self.topo.config(text=self.T("No topo"))
        for rotulo, nome in zip(self.titulos, ["Notícias principais e críticas", "Outras áreas"]):
            rotulo.config(text=self.T(nome))
        self.saudar()
        self.mostrar()

    def informar(self):
        if not self.atualizado:
            return
        aviso = f'{self.T("Atualizado às")} {self.atualizado:%H:%M}.'
        if self.falhas:
            aviso += f' {self.T("Sem resposta de")}: {", ".join(self.falhas)}.'
        self.status.config(text=aviso)

    def receber(self):
        if not self.fila_trad.empty():
            feitas, erros = self.fila_trad.get()
            self.traducoes.update(feitas)
            self.falhou |= erros
            self.traduzindo = False
            self.mostrar()
            if erros:
                self.status.config(text="Tradução indisponível. Mostrando o texto original.")
        if not self.fila.empty():
            itens, self.falhas = self.fila.get()
            self.ocupado, self.atualizado = False, datetime.now()
            criticos = {i["link"] for i in itens if i["nivel"] == "Crítico"}
            if self.vistos and criticos - self.vistos:
                winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
            self.vistos |= criticos
            self.itens = itens or self.itens
            self.informar()
            self.mostrar()
        self.after(500, self.receber)

    def cartao(self, pai, etiqueta, cor, titulo, rodape, link):
        q = tk.Frame(pai, bg=CARTAO, bd=1, relief="solid", cursor="hand2")
        q.pack(fill="x", padx=6, pady=4)
        rotulos = [texto_flexivel(q, text=etiqueta, fg=cor, bg=CARTAO, font=(FONTE, 8, "bold")),
                   texto_flexivel(q, text=titulo, fg=TEXTO, bg=CARTAO, font=(FONTE, 10)),
                   texto_flexivel(q, text=rodape, fg=SUAVE, bg=CARTAO, font=(FONTE, 8))]
        for w in (q, *rotulos):
            w.bind("<Button-1>", lambda e: link.startswith("http") and webbrowser.open(link))

    def noticia(self, pai, i, pendentes):
        destino = "en" if self.idioma.get() == "English" else "pt"
        original = "pt" if i["fonte"] == "CERT.br" else "en"
        titulo, chave = i["titulo"], (i["titulo"], destino)
        if destino != original:
            if chave in self.traducoes:
                titulo = self.traducoes[chave]
            elif chave not in self.falhou and chave not in pendentes:
                pendentes.append(chave)
        self.cartao(pai, self.T(i["nivel"]), CORES[i["nivel"]], titulo,
                    f'{i["fonte"]}, {i["data"].astimezone():%d/%m}', i["link"])

    def alternar(self, area):
        self.aberta = None if self.aberta == area else area
        self.mostrar()

    def mostrar(self):
        pendentes = []
        vazio = self.T("Nada nesta área por enquanto.")
        self.principal.limpar()
        destaques = [i for i in self.itens if i["nivel"] != "Info"][:30]
        for i in destaques:
            self.noticia(self.principal.dentro, i, pendentes)
        if not destaques:
            texto_flexivel(self.principal.dentro, text=vazio, bg=CARTAO, font=(FONTE, 9))

        self.lateral.limpar()
        minhas = self.perfil.get("areas", [])
        for area in [*minhas, *(a for a in AREAS if a not in minhas), "Eventos"]:
            aberta = self.aberta == area
            estrela = "★ " if area in minhas else ""
            tk.Button(self.lateral.dentro, text=f'{estrela}{self.T(area)}   {"▼" if aberta else "▶"}',
                      command=lambda a=area: self.alternar(a), anchor="w", bg=CARTAO, fg="#215dc6",
                      activebackground="#ffe6a0", font=(FONTE, 10, "bold"), relief="raised", bd=2,
                      padx=10, pady=7).pack(fill="x", padx=6, pady=(6, 0))
            if not aberta:
                continue
            if area == "Eventos":
                for data, nome, link in sorted(EVENTOS):
                    self.cartao(self.lateral.dentro, self.T("Evento"), CORES["Info"], nome, data, link)
                sel = EVENTOS
            else:
                sel = [i for i in self.itens if area in i["areas"]][:8]
                for i in sel:
                    self.noticia(self.lateral.dentro, i, pendentes)
            if not sel:
                texto_flexivel(self.lateral.dentro, text=vazio, bg=PAINEL, font=(FONTE, 9))
        self.pedir_traducao(pendentes)

    def T(self, texto):
        return EN.get(texto, texto) if self.idioma.get() == "English" else texto

    def carregar_perfil(self):
        try:
            p = json.loads(ARQUIVO_PERFIL.read_text(encoding="utf-8"))
            p["areas"] = [a for a in p["areas"] if a in AREAS]
            if not p["nome"] or not p["areas"]:
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError):
            self.boas_vindas()
            return
        self.perfil = p
        self.idioma.set(p.get("idioma", "Português"))
        self.fixo.set(p.get("no_topo", True))
        self.attributes("-topmost", self.fixo.get())
        self.aplicar_perfil()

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
        x, y = (self.winfo_screenwidth() - 560) // 2, max((self.winfo_screenheight() - 520) // 2, 0)
        self.geometry(f"560x520+{x}+{y}")
        tela = self.tela = tk.Frame(self, bg=FUNDO)
        tela.place(x=0, y=0, relwidth=1, relheight=1)
        tk.Label(tela, text=self.T("Bem-vindo! Me diga seu nome\ne selecione as áreas em que trabalha ou tem interesse."),
                 bg=FUNDO, fg=TEXTO, font=("Segoe UI", 13)).pack(pady=(30, 16))
        nome = tk.Entry(tela, font=("Segoe UI", 13), justify="center", width=28)
        nome.insert(0, self.perfil.get("nome", ""))
        nome.pack()
        nome.focus_set()
        grade = tk.Frame(tela, bg=FUNDO)
        grade.pack(pady=24)
        marcadas = set(self.perfil.get("areas", []))

        def bolinha(n, area):
            c = tk.Canvas(grade, width=128, height=44, bg=FUNDO, highlightthickness=1,
                          highlightbackground=FUNDO, highlightcolor=TEXTO, cursor="hand2", takefocus=True)

            def pintar():
                c.delete("all")
                ativo = area in marcadas
                c.create_line(20, 23, 110, 23, width=34, capstyle="round", fill="#316ac5" if ativo else CARTAO)
                c.create_text(65, 23, text=self.T(area), fill="white" if ativo else TEXTO, font=("Segoe UI", 9, "bold"))

            def alternar(e):
                marcadas.symmetric_difference_update({area})
                pintar()

            c.bind("<Button-1>", alternar)
            c.bind("<space>", alternar)
            c.grid(row=n // 4, column=n % 4, pady=6)
            pintar()

        for n, area in enumerate(AREAS):
            bolinha(n, area)
        aviso = tk.Label(tela, bg=FUNDO, fg=CORES["Alto"])

        def comecar(e=None):
            if not nome.get().strip() or not marcadas:
                aviso.config(text=self.T("Preencha o nome e escolha ao menos uma área."))
                return
            self.perfil = {"nome": nome.get().strip(), "areas": [a for a in AREAS if a in marcadas]}
            tela.destroy()
            self.tela = None
            self.geometry(self.normal)
            self.aplicar_perfil()

        nome.bind("<Return>", comecar)
        tk.Button(tela, text=self.T("Começar"), font=("Segoe UI", 11), width=16, command=comecar).pack()
        aviso.pack(pady=8)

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


if __name__ == "__main__":
    Radar().mainloop()
