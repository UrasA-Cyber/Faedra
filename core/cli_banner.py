# Uras AKAS | urasakas.com
import os
import sys
import time
import shutil
import socket
import getpass
from datetime import datetime

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.align import Align
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

LOGO_LINES = [
    " ███████╗ █████╗ ███████╗██████╗ ██████╗  █████╗     ██████╗ ██████╗  ██████╗ ",
    " ██╔════╝██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔══██╗    ██╔══██╗██╔══██╗██╔═══██╗",
    " █████╗  ███████║█████╗  ██║  ██║██████╔╝███████║    ██████╔╝██████╔╝██║   ██║",
    " ██╔══╝  ██╔══██║██╔══╝  ██║  ██║██╔══██╗██╔══██║    ██╔═══╝ ██╔══██╗██║   ██║",
    " ██║     ██║  ██║███████╗██████╔╝██║  ██║██║  ██║    ██║     ██║  ██║╚██████╔╝",
    " ╚═╝     ╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝    ╚═╝     ╚═╝  ╚═╝ ╚═════╝ "
]

GRADIENT_COLORS = ["bright_cyan", "cyan", "deep_sky_blue1", "dodger_blue1", "blue_violet", "magenta"]

def _check_external_tools() -> list:
    """Sistemdeki harici güvenlik araçlarının durumunu canlı kontrol eder."""
    tools = ["wafw00f", "whatweb", "nuclei", "subfinder", "httpx", "nmap"]
    results = []
    for tool in tools:
        found = shutil.which(tool) is not None
        results.append((tool, found))
    return results

def _build_gradient_logo() -> Text:
    """Logoya yukarıdan aşağıya siber gradyan renk geçişi uygular."""
    logo_text = Text()
    for idx, line in enumerate(LOGO_LINES):
        color = GRADIENT_COLORS[idx % len(GRADIENT_COLORS)]
        logo_text.append(line + "\n", style=f"bold {color}")
    return logo_text

def show_cli_login(version: str = "10.0.0", require_auth: bool = False) -> dict:
    """
    Faedra Pro için animasyonlu, canlı sistem kontrollü sinematik CLI açılış ekranı.
    """
    os.system("cls" if os.name == "nt" else "clear")
    operator_name = os.getenv("FAEDRA_OPERATOR", "Uras AKAS")
    hostname = socket.gethostname()

    if not RICH_AVAILABLE:
        print("\033[96m" + "\n".join(LOGO_LINES) + "\033[0m")
        print(f"FAEDRA PRO v{version} | Operator: {operator_name}")
        return {"operator": operator_name, "authenticated": True}

    console = Console()

    # 1. Gradyan Logo ve Üst Bilgi Kartı
    logo = _build_gradient_logo()
    tagline = Text.assemble(
        ("⚡ AUTONOMOUS OFFENSIVE RECON & BUG BOUNTY INTELLIGENCE ENGINE ⚡\n", "bold white"),
        (f"Version: ", "dim white"), (f"v{version} Enterprise", "bold bright_cyan"),
        ("  |  ", "dim white"),
        ("Operator: ", "dim white"), (f"{operator_name}", "bold bright_magenta"),
        ("  |  ", "dim white"),
        ("Node: ", "dim white"), (f"{hostname}", "bold green")
    )

    banner_content = Align.center(Text.assemble(logo, "\n", tagline))
    console.print(Panel(banner_content, border_style="bright_cyan", box=box.HEAVY, padding=(1, 2)))

    # 2. Canlı Başlatma (Boot Sequence) Animasyonu
    boot_steps = [
        ("Initializing Asyncio & SQLite WAL Storage...", 0.15),
        ("Loading Scope Guard & Out-of-Scope Firewall...", 0.15),
        ("Mounting JS SourceMap & AST Endpoint Extractor...", 0.15),
        ("Connecting OAST Out-of-Band Callback Listener...", 0.15),
        ("Calibrating False-Positive & WAF Evasion Filters...", 0.15),
    ]

    with Progress(
        SpinnerColumn("dots12", style="bold bright_magenta"),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        BarColumn(bar_width=35, style="blue", complete_style="bright_cyan", finished_style="bold green"),
        TaskProgressColumn(),
        console=console,
        transient=True
    ) as progress:
        task = progress.add_task("Booting Faedra Core...", total=len(boot_steps))
        for desc, delay in boot_steps:
            progress.update(task, description=desc)
            time.sleep(delay)
            progress.advance(task)

    # 3. Yan Yana İki Sütunlu Sistem & Araç Durum Paneli
    core_table = Table(box=box.SIMPLE, show_header=True, header_style="bold bright_cyan", expand=True)
    core_table.add_column("Engine Module", style="white")
    core_table.add_column("State", justify="right")
    core_table.add_row("Batch Orchestrator", "[bold green]● READY[/bold green]")
    core_table.add_row("JS & Param Miner", "[bold green]● ACTIVE[/bold green]")
    core_table.add_row("OAST & Race Engine", "[bold green]● ARMED[/bold green]")
    core_table.add_row("Diff & Correlation", "[bold green]● ONLINE[/bold green]")

    tools_table = Table(box=box.SIMPLE, show_header=True, header_style="bold bright_magenta", expand=True)
    tools_table.add_column("External Binary", style="white")
    tools_table.add_column("Detection", justify="right")
    for tool_name, is_installed in _check_external_tools():
        status_str = "[bold green]✔ FOUND[/bold green]" if is_installed else "[dim yellow]○ OPTIONAL[/dim yellow]"
        tools_table.add_row(tool_name, status_str)

    layout_table = Table.grid(expand=True, padding=(0, 1))
    layout_table.add_column(ratio=1)
    layout_table.add_column(ratio=1)
    layout_table.add_row(
        Panel(core_table, title="[bold cyan]CORE SUBSYSTEMS[/bold cyan]", border_style="cyan"),
        Panel(tools_table, title="[bold magenta]EXTERNAL TOOLCHAIN[/bold magenta]", border_style="magenta")
    )
    console.print(layout_table)

    # 4. Operatör Doğrulama veya Hızlı Başlatma Alt Bilgisi
    if require_auth:
        console.print(Panel("[bold yellow]🔒 RESTRICTED ACCESS — ENTER OPERATOR KEY TO UNLOCK[/bold yellow]", border_style="yellow"))
        expected_key = os.getenv("FAEDRA_ACCESS_KEY", "faedra-pro")
        for attempt in range(3):
            entered_key = getpass.getpass("🔑 Operator Key: ")
            if entered_key == expected_key:
                console.print("[bold green]✔ IDENTITY VERIFIED. LAUNCHING SCANNER...[/bold green]\n")
                time.sleep(0.4)
                break
            console.print(f"[bold red]✘ INVALID KEY ({2 - attempt} attempts remaining)[/bold red]")
        else:
            console.print("[bold red]⛔ SECURITY LOCKOUT. TERMINATING.[/bold red]")
            sys.exit(1)
    else:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        console.print(
            Align.center(
                f"[bold green]✔ SESSION INITIALIZED[/bold green] [dim]•[/dim] "
                f"[white]Operator:[/white] [bold cyan]{operator_name}[/bold cyan] [dim]•[/dim] "
                f"[white]UTC/Local:[/white] [dim]{now_str}[/dim]\n"
            )
        )

    return {"operator": operator_name, "authenticated": True}
