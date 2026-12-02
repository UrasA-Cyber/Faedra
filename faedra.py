#!/usr/bin/env python3
"""
Faedra Pro - Command Line Interface
Author: Uras AKAS | urasakas.com

Interactive numbered menu by default.
Subcommands still work for scripting: recon, full, modules, tools, dashboard...
"""

from __future__ import annotations
import asyncio
import json
import sys
from pathlib import Path
from typing import Optional, List

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from rich.prompt import Prompt, Confirm

from core.config import load_config
from core.orchestrator import Orchestrator
from core.models import ScanJob, utc_now
from core.report import generate_html_report, generate_pdf_report
from core.command_tracker import CommandTracker
from core.false_positive import summarize_false_positive_risk, is_noise_finding
from core.scope import ScopeError, ScopePolicy
from core.batch import (
    targets_from_scope, targets_from_file, prioritize_modules, build_campaign_clusters,
)

app = typer.Typer(
    name="faedra",
    help="Faedra 10.0.0 — Defensive Security Platform — Security Assessment Platform\nAuthor: Uras AKAS | urasakas.com",
    add_completion=False,
    invoke_without_command=True,
)
console = Console()


def banner(animate: bool = True):
    import os
    import time
    import socket
    from datetime import datetime
    from rich.align import Align
    from rich.text import Text
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from utils.tools import detect_all

    os.system("cls" if os.name == "nt" else "clear")

    logo_lines = [
        " ███████╗ █████╗ ███████╗██████╗ ██████╗  █████╗     ██████╗ ██████╗  ██████╗ ",
        " ██╔════╝██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔══██╗    ██╔══██╗██╔══██╗██╔═══██╗",
        " █████╗  ███████║█████╗  ██║  ██║██████╔╝███████║    ██████╔╝██████╔╝██║   ██║",
        " ██╔══╝  ██╔══██║██╔══╝  ██║  ██║██╔══██╗██╔══██║    ██╔═══╝ ██╔══██╗██║   ██║",
        " ██║     ██║  ██║███████╗██████╔╝██║  ██║██║  ██║    ██║     ██║  ██║╚██████╔╝",
        " ╚═╝     ╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝    ╚═╝     ╚═╝  ╚═╝ ╚═════╝ "
    ]
    colors = ["bright_red", "red", "indian_red1", "deep_pink2", "magenta", "bright_cyan"]

    logo_text = Text()
    for i, line in enumerate(logo_lines):
        logo_text.append(line + "\n", style=f"bold {colors[i % len(colors)]}")

    subtitle = Text.assemble(
        ("⚡ ADVANCED MODULAR SECURITY ASSESSMENT & BUG BOUNTY FRAMEWORK ⚡\n", "bold white"),
        ("Version: ", "dim white"), ("v10.0.0", "bold bright_cyan"),
        ("  •  ", "dim white"),
        ("Author: ", "dim white"), ("Uras AKAS | urasakas.com", "bold red"),
        ("  •  ", "dim white"),
        ("Host: ", "dim white"), (socket.gethostname(), "bold green")
    )

    console.print(
        Panel(
            Align.center(Text.assemble(logo_text, "\n", subtitle)),
            border_style="bright_red",
            box=box.DOUBLE_EDGE,
            padding=(1, 2),
        )
    )

    if animate:
        steps = [
            "Loading Orchestrator & Scope Guard...",
            "Initializing JS Analyzer, Param Miner & OAST Listener...",
            "Calibrating False-Positive & WAF Evasion Engines...",
        ]
        with Progress(
            SpinnerColumn("dots12", style="bold bright_red"),
            TextColumn("[bold cyan]{task.description}[/bold cyan]"),
            BarColumn(bar_width=30, style="dim red", complete_style="bright_red", finished_style="bold green"),
            console=console,
            transient=True,
        ) as progress:
            t = progress.add_task("Booting...", total=len(steps))
            for step in steps:
                progress.update(t, description=step)
                time.sleep(0.18)
                progress.advance(t)

    # Gerçek sistem durumu özeti (senin kendi modüllerin ve araçların)
    orch = Orchestrator()
    total_mods = len(orch.list_modules())
    tool_status = detect_all()
    avail_tools = sum(1 for v in tool_status.values() if v)
    total_tools = len(tool_status)

    status_bar = Table.grid(expand=True)
    status_bar.add_column(justify="left")
    status_bar.add_column(justify="center")
    status_bar.add_column(justify="right")
    status_bar.add_row(
        f"[bold green]● ENGINE ONLINE[/bold green] [dim]({total_mods} Modules Loaded)[/dim]",
        f"[bold cyan]⚙ TOOLCHAIN:[/bold cyan] [bold white]{avail_tools}/{total_tools}[/bold white] [dim]Ready[/dim]",
        f"[dim]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]",
    )
    console.print(Panel(status_bar, border_style="dim red", box=box.ROUNDED))


def show_menu():
    console.print()
    console.print(Panel.fit(
        "[bold]Ana Menü[/bold]\n\n"
        "[cyan]1[/cyan]  Hızlı Recon          [dim](quick profil)[/dim]\n"
        "[cyan]2[/cyan]  Bug Bounty Tarama    [dim](bugbounty profil)[/dim]\n"
        "[cyan]3[/cyan]  Derin Analiz         [dim](deep profil)[/dim]\n"
        "[cyan]4[/cyan]  Sürekli İzleme       [dim](monitor)[/dim]\n"
        "[cyan]5[/cyan]  Modülleri Listele\n"
        "[cyan]6[/cyan]  Dış Araç Durumu\n"
        "[cyan]7[/cyan]  Web Dashboard\n"
        "[cyan]8[/cyan]  Özel Modül Seçimi\n"
        "[cyan]9[/cyan]  Yardım (/help)\n"
        "[cyan]10[/cyan] Scope'a Göre Araç Menüsü\n"
        "[cyan]0[/cyan]  Çıkış",
        title="[bold red]FAEDRA PRO[/bold red]",
        border_style="red",
    ))
    console.print()


def ask_target() -> str:
    while True:
        target = Prompt.ask("[bold]Hedef[/bold] (domain veya IP)").strip()
        if target:
            return target
        console.print("[red]Hedef boş olamaz.[/red]")


def ask_safe_mode() -> bool:
    safe = Confirm.ask("Safe Mode açık kalsın mı?", default=True)
    if not safe and not Confirm.ask(
        "[bold red]Safe Mode kapatılıyor.[/bold red] Bu hedefi test etmek için yazılı yetkin var mı?",
        default=False,
    ):
        console.print("[yellow]Safe Mode açık bırakıldı.[/yellow]")
        return True
    return safe


def require_authorization(safe: bool, confirmed: bool) -> None:
    """Leaving safe mode on the CLI needs an explicit, conscious confirmation."""
    if safe or confirmed:
        return
    if sys.stdin.isatty() and Confirm.ask(
        "[bold red]--no-safe aktif edilecek.[/bold red] Bu hedef için yazılı yetkin var mı?", default=False
    ):
        return
    console.print("[red]--no-safe için yetki onayı gerekli: --confirm-authorized ekleyin.[/red]")
    raise typer.Exit(code=2)


def run_modules_list():
    orch = Orchestrator()
    table = Table(title="Available Modules", box=box.ROUNDED)
    table.add_column("#", style="dim", width=3)
    table.add_column("Name", style="cyan")
    table.add_column("Version", style="dim")
    table.add_column("Active?", justify="center")
    table.add_column("Description")
    for i, name in enumerate(orch.list_modules(), 1):
        mod = orch.get_module(name)
        table.add_row(
            str(i),
            name,
            getattr(mod, "version", "?"),
            "Yes" if (mod and mod.is_active) else "No",
            mod.description if mod else "",
        )
    console.print(table)


def run_tools_status():
    from utils.tools import detect_all, TOOLS
    table = Table(title="External Tools (Faedra 3.0)", box=box.ROUNDED)
    table.add_column("Tool", style="cyan")
    table.add_column("Status", justify="center")
    table.add_column("Description")
    status = detect_all()
    present = 0
    for name, desc in TOOLS.items():
        ok = status.get(name, False)
        if ok:
            present += 1
        table.add_row(name, "[green]OK[/green]" if ok else "[red]missing[/red]", desc)
    console.print(table)
    total = len(TOOLS)
    console.print(
        f"\n[bold]{present}/{total}[/bold] araç mevcut. "
        "[dim]Eksik araçlar kurulu değilse ilgili adımlar atlanır veya soft-fail olur.[/dim]"
    )


def run_custom_modules():
    orch = Orchestrator()
    names = orch.list_modules()
    console.print("\n[bold]Modüller:[/bold]")
    for i, name in enumerate(names, 1):
        console.print(f"  [cyan]{i}[/cyan]  {name}")
    raw = Prompt.ask(
        "\nSeçim (virgülle; örn: 1,3,5) veya isim yaz",
        default="",
    ).strip()
    if not raw:
        console.print("[yellow]Seçim yapılmadı.[/yellow]")
        return
    selected = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if part.isdigit():
            idx = int(part) - 1
            if 0 <= idx < len(names):
                selected.append(names[idx])
        elif part in names:
            selected.append(part)
    if not selected:
        console.print("[red]Geçerli modül seçilmedi.[/red]")
        return
    target = ask_target()
    safe = ask_safe_mode()
    console.print(f"[dim]Seçilen modüller: {', '.join(selected)}[/dim]\n")
    asyncio.run(_run(target, profile="custom", safe=safe, module_names=selected))


def interactive_loop():
    banner()
    console.print(
        "[yellow]Uyarı:[/yellow] Sadece [bold]yetkili olduğun[/bold] sistemlerde kullan.\n"
    )
    while True:
        show_menu()
        choice = Prompt.ask(
            "[bold]Seçimin[/bold]",
            choices=["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"],
            default="1",
        )

        if choice == "0":
            console.print("\n[green]Görüşürüz.[/green]")
            break

        if choice == "1":
            target = ask_target()
            safe = ask_safe_mode()
            asyncio.run(_run(target, profile="quick", safe=safe))

        elif choice == "2":
            target = ask_target()
            safe = ask_safe_mode()
            asyncio.run(_run(target, profile="bugbounty", safe=safe))

        elif choice == "3":
            target = ask_target()
            safe = ask_safe_mode()
            asyncio.run(_run(target, profile="deep", safe=safe))

        elif choice == "4":
            target = ask_target()
            scope_file = Prompt.ask("Scope YAML dosyası (boş = yalnızca hedef host)", default="").strip() or None
            hours = Prompt.ask("Kaç saatte bir taransın?", default="24")
            try:
                interval = max(1, int(hours))
            except ValueError:
                interval = 24
            console.print(f"[yellow]Monitor başlıyor ({interval}h). Durdurmak için Ctrl+C.[/yellow]\n")
            try:
                while True:
                    asyncio.run(_run(target, profile="monitor", safe=True, scope_file=scope_file))
                    console.print(f"\n[dim]{interval} saat bekleniyor...[/dim]\n")
                    import time
                    time.sleep(interval * 3600)
            except KeyboardInterrupt:
                console.print("\n[green]İzleme durduruldu.[/green]")

        elif choice == "5":
            run_modules_list()

        elif choice == "6":
            run_tools_status()

        elif choice == "7":
            console.print("[cyan]Dashboard açılıyor → http://1210.0.0.1:8787[/cyan]")
            console.print("[dim]Durdurmak için Ctrl+C[/dim]\n")
            try:
                import dashboard as dash
                dash.main()
            except KeyboardInterrupt:
                console.print("\n[green]Dashboard kapatıldı.[/green]")

        elif choice == "8":
            run_custom_modules()

        elif choice == "9":
            show_help()

        elif choice == "10":
            scope_file = Prompt.ask("Scope YAML dosyası", default="config/scope.example.yaml").strip()
            scope_tools_menu(scope_file)

        if choice in {"1", "2", "3", "8", "10"}:
            if not Confirm.ask("\nMenüye dönülsün mü?", default=True):
                console.print("\n[green]Görüşürüz.[/green]")
                break


def show_help():
    """Print a practical Turkish operator guide."""
    console.print(Panel.fit(
        "[bold red]FAEDRA 5.0 — YARDIM[/bold red]\n"
        "Yetkili güvenlik değerlendirmeleri için modüler araç seti.",
        border_style="red",
    ))
    console.print("\n[bold cyan]Hızlı başlangıç[/bold cyan]")
    console.print("  python faedra.py                 # İnteraktif ana menü")
    console.print("  python faedra.py /help           # Bu yardım ekranı")
    console.print("  python faedra.py --help          # Komutların kısa listesi")
    console.print("  python faedra.py modules         # Modülleri listele")
    console.print("  python faedra.py tools           # Harici araç durumları")
    console.print("  python faedra.py scope-tools --scope-file config/scope.example.yaml # İç içe scope araç menüsü + recon raporu")
    console.print("  python faedra.py recon-report --scope-file config/scope.example.yaml # Scope araç planı + teknoloji fingerprint")
    console.print("  python faedra.py recon-report --scope-file config/scope.example.yaml --no-probe # Ağ isteği olmadan plan")
    console.print("\n[bold cyan]Tarama komutları[/bold cyan]")
    console.print("  python faedra.py recon <hedef> --profile quick")
    console.print("  python faedra.py full <hedef> --profile bugbounty")
    console.print("  python faedra.py full --from-scope config/scope.example.yaml --profile deep --safe --concurrency 5")
    console.print("  python faedra.py full --targets-file targets.txt --scope-file config/scope.example.yaml --safe --concurrency 5")
    console.print("  python faedra.py scope-check <hedef> --scope-file config/scope.example.yaml")
    console.print("  python faedra.py monitor <hedef> --interval 24")
    console.print("  python faedra.py full <hedef> --profile deep --no-safe --scope-file config/scope.example.yaml --confirm-authorized")
    console.print("\n[bold cyan]Analiz ve raporlama[/bold cyan]")
    console.print("  python faedra.py dashboard       # Yerel rapor paneli")
    console.print("  python faedra.py diagnostics     # Kayıtlı tarama tanı özeti")
    console.print("  python faedra.py compare <eski-id> <yeni-id>")
    console.print("  python faedra.py asset-graph     # Varlık ilişkileri JSON çıktısı")
    console.print("  python faedra.py remediation-plan")
    console.print("  python faedra.py threat-import <feed.json>")
    console.print("  python faedra.py threat-correlate")
    console.print("  python faedra.py trust-score <metrics.json>")
    console.print("\n[bold cyan]API ve istemci[/bold cyan]")
    console.print("  python faedra.py api            # Varsayılan: localhost:8765")
    console.print("  python faedra.py desktop        # Yerel masaüstü web arayüzü")
    console.print("  Flutter istemcisi: apps/faedra_app dizininde flutter pub get && flutter run")
    console.print("\n[bold cyan]Temel iş akışı[/bold cyan]")
    console.print("  1. Python 3.10+ kur ve bağımlılıkları yükle: pip install -r requirements.txt")
    console.print("  2. config/scope.example.yaml dosyasını config/scope.yaml olarak kopyala.")
    console.print("  3. Scope dosyasına yalnızca yazılı izin verilen hedefleri ekle.")
    console.print("  4. scope-check ile hedefin izin listesinde olduğunu doğrula.")
    console.print("  5. Önce safe mode ile recon/full çalıştır.")
    console.print("  6. data/reports ve data/api_scans içindeki sonuçları incele.")
    console.print("\n[bold yellow]Güvenlik notları[/bold yellow]")
    console.print("  • Yalnızca sahibi olduğun veya yazılı test iznin bulunan sistemleri değerlendir.")
    console.print("  • Safe mode varsayılan olarak açıktır; --no-safe daha etkin kontroller çalıştırabilir.")
    console.print("  • Batch: full --from-scope scope.yaml veya --targets-file targets.txt --scope-file scope.yaml --concurrency 5")
    console.print("  • Batch Safe Mode tüm worker'lar arasında ortak rate-limit + jitter uygular; wildcard scope kayıtları hedefe genişletilmez.")
    console.print("  • --no-safe için --confirm-authorized gerekir; scope allowlist yine ayrıca verilmelidir.")
    console.print("  • API'yi ağ arayüzüne açmadan önce güçlü FAEDRA_API_TOKEN/FAEDRA_API_TOKENS ayarla.")
    console.print("  • Bu dev sürümü OIDC/MFA, PostgreSQL RLS ve dağıtık worker altyapısını sağlamaz.")
    console.print("  • Harici araçlar (nmap, nuclei, httpx vb.) isteğe bağlıdır; eksikleri 'tools' ile gör.")
    console.print("\n[dim]Ayrıntılar: README.md, QUICKSTART.md, docs/FAEDRA_4.0_DEV4-10.md[/dim]")


@app.command(name="help")
def help_cmd():
    """Show the Faedra operator guide."""
    show_help()


@app.command(name="/help")
def slash_help_cmd():
    """Slash-command compatible alias for the Faedra operator guide."""
    show_help()


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    """Argümansız çalıştırılırsa interaktif menü açılır."""
    if ctx.invoked_subcommand is None:
        interactive_loop()


@app.command()
def recon(
    target: str = typer.Argument(..., help="Target domain or IP"),
    profile: str = typer.Option("quick", "--profile", "-p"),
    safe: bool = typer.Option(True, "--safe/--no-safe"),
    scope_file: Optional[str] = typer.Option(None, "--scope-file", help="YAML allowlist scope file"),
    confirm_authorized: bool = typer.Option(False, "--confirm-authorized", help="Confirm written authorization (required with --no-safe)"),
):
    """Run a recon-oriented pipeline."""
    banner()
    require_authorization(safe, confirm_authorized)
    asyncio.run(_run(target, profile=profile, safe=safe, scope_file=scope_file))


@app.command()
def full(
    target: Optional[str] = typer.Argument(None, help="Target domain or IP (omit for batch mode)"),
    profile: str = typer.Option("bugbounty", "--profile", "-p"),
    safe: bool = typer.Option(True, "--safe/--no-safe"),
    modules: Optional[str] = typer.Option(None, "--modules", "-m"),
    scope_file: Optional[str] = typer.Option(None, "--scope-file", help="YAML allowlist scope file"),
    from_scope: Optional[Path] = typer.Option(None, "--from-scope", exists=True, file_okay=True, dir_okay=False, help="Run every concrete target declared in this scope file"),
    targets_file: Optional[Path] = typer.Option(None, "--targets-file", exists=True, file_okay=True, dir_okay=False, help="Newline-delimited targets file; requires --scope-file"),
    concurrency: int = typer.Option(5, "--concurrency", min=1, max=20, help="Maximum concurrent target jobs in batch mode"),
    confirm_authorized: bool = typer.Option(False, "--confirm-authorized", help="Confirm written authorization (required with --no-safe)"),
    hackerone: Optional[str] = typer.Option(None, "--hackerone", metavar="URL", help="HackerOne program URL'sinden scope çek ve tara"),
):
    """Run a full assessment against one target or a scope/targets batch."""
    banner()
    require_authorization(safe, confirm_authorized)
    mod_list = [m.strip() for m in modules.split(",") if m.strip()] if modules else None

    if hackerone and (scope_file or from_scope or targets_file):
        raise typer.BadParameter("--hackerone cannot be combined with --scope-file, --from-scope, or --targets-file")
    if hackerone and not target:
        raise typer.BadParameter("--hackerone requires a positional target")
    if from_scope and targets_file:
        raise typer.BadParameter("Use either --from-scope or --targets-file, not both")
    if from_scope and scope_file:
        raise typer.BadParameter("--from-scope already supplies the scope file; omit --scope-file")
    if (from_scope or targets_file) and target:
        raise typer.BadParameter("Do not supply a positional target together with batch options")
    scope_policy: Optional[ScopePolicy] = None
    if hackerone:
        try:
            scope_policy = ScopePolicy.from_hackerone_url(hackerone)
            console.print(f"[cyan]HackerOne scope:[/cyan] {scope_policy.name} ({scope_policy.source})")
        except Exception as exc:
            console.print(f"[red]HackerOne scope load failed:[/red] {exc}")
            raise typer.Exit(code=2)

    if from_scope or targets_file:
        if from_scope:
            policy_path = from_scope
        else:
            if not scope_file:
                raise typer.BadParameter("--targets-file requires --scope-file")
            policy_path = Path(scope_file)
        try:
            policy = ScopePolicy.from_file(policy_path)
            targets = targets_from_scope(policy) if from_scope else targets_from_file(targets_file, policy)
        except ScopeError as exc:
            console.print(f"[red]Batch scope validation failed:[/red] {exc}")
            raise typer.Exit(code=2)
        console.print(f"[cyan]Batch mode:[/cyan] {len(targets)} concrete, in-scope targets | concurrency={concurrency} | safe={safe}")
        asyncio.run(_run_batch(targets, profile=profile, safe=safe, module_names=mod_list,
                               scope_policy=policy, concurrency=concurrency))
        return

    if not target:
        raise typer.BadParameter("Provide a target, --from-scope, --targets-file, or --hackerone")
    asyncio.run(_run(target, profile=profile, safe=safe, module_names=mod_list,
                     scope_file=scope_file, scope_policy=scope_policy))


def scope_tools_menu(scope_file: str):
    """Nested, scope-derived tool menu. Only passive enumerators may be launched here."""
    from core.recon_catalog import TOOL_CATALOG, scope_targets, tool_status
    from core.scope import ScopePolicy, ScopeError
    from utils.proc import run_tool
    import asyncio
    import json
    from datetime import datetime, timezone

    try:
        policy = ScopePolicy.from_file(scope_file)
        targets = scope_targets(policy)
    except ScopeError as exc:
        console.print(f"[red]Scope invalid:[/red] {exc}")
        return
    if not targets:
        console.print("[yellow]Scope içinde açıkça listelenmiş host/URL bulunamadı.[/yellow]")
        return
    # Opening the scope tool menu also produces a technology/recon report. This
    # is one GET per explicit target at most, and scope policy can block it.
    try:
        from core.recon_catalog import build_recon_report, save_recon_report
        recon_config = load_config()
        recon = build_recon_report(scope_file, probe=True, headers=recon_config.scan.extra_headers)
        recon_path = save_recon_report(recon, recon_config.paths.reports_dir)
        console.print(f"[green]Scope recon report:[/green] {recon_path}")
        for item in recon.get("targets", []):
            techs = ", ".join(item.get("technologies", [])) or "no fingerprint / blocked by policy"
            console.print(f"[dim]{item['target']} — {item.get('technology_detection')}: {techs}[/dim]")
    except Exception as exc:
        console.print(f"[yellow]Recon report not created:[/yellow] {exc}")
    console.print(Panel.fit(f"[bold]Scope:[/bold] {policy.name}\n[bold]Targets:[/bold] {len(targets)}\n[bold]Automated testing prohibited:[/bold] {policy.policy.get('automated_testing_prohibited', False)}", title="Scope Tool Planner"))
    categories = list(TOOL_CATALOG)
    while True:
        console.print("\n[bold]Kategoriler[/bold]")
        for i, category in enumerate(categories, 1):
            console.print(f"[cyan]{i}[/cyan] {category}")
        console.print("[cyan]0[/cyan] Geri")
        choice = Prompt.ask("Kategori", default="0")
        if choice == "0":
            return
        if not choice.isdigit() or not 1 <= int(choice) <= len(categories):
            console.print("[red]Geçersiz seçim.[/red]")
            continue
        category = categories[int(choice)-1]
        tools = TOOL_CATALOG[category]
        console.print(f"\n[bold]{category}[/bold]")
        for i, tool in enumerate(tools, 1):
            if not tool_status(tool["binary"]):
                status = "[red]missing[/red]"
            elif policy.policy.get("automated_testing_prohibited", False) and tool["mode"] != "manual":
                status = "[red]policy blocked[/red]"
            elif tool["mode"] in {"active", "active-high", "automated-scanner"}:
                status = "[yellow]manual approval required[/yellow]"
            else:
                status = "[green]available[/green]"
            console.print(f"[cyan]{i}[/cyan] {tool['name']} — {status} — [dim]{tool['mode']}[/dim]")
        console.print("[cyan]0[/cyan] Kategorilere dön")
        selected = Prompt.ask("Araç", default="0")
        if selected == "0":
            continue
        if not selected.isdigit() or not 1 <= int(selected) <= len(tools):
            console.print("[red]Geçersiz seçim.[/red]")
            continue
        tool = tools[int(selected)-1]
        if not tool_status(tool["binary"]):
            console.print(f"[yellow]{tool['binary']} kurulu değil. Araç atlandı; başka araç kullanarak bulgu uydurulmadı.[/yellow]")
            continue
        console.print("\n[bold]Scope hedefleri[/bold]")
        for i, target in enumerate(targets, 1):
            console.print(f"[cyan]{i}[/cyan] {target}")
        target_choice = Prompt.ask("Hedef", default="1")
        if not target_choice.isdigit() or not 1 <= int(target_choice) <= len(targets):
            console.print("[red]Geçersiz hedef.[/red]")
            continue
        target = targets[int(target_choice)-1]
        try:
            policy.assert_target(target)
        except ScopeError as exc:
            console.print(f"[red]Scope engeli:[/red] {exc}")
            continue
        if policy.policy.get("automated_testing_prohibited", False):
            console.print("[red]Bu program scope dosyasında otomatik test yasak. Araç yalnızca planlandı; çalıştırılmadı.[/red]")
            continue
        # Nmap is available only as a bounded, explicitly confirmed scan of
        # ports already listed in the scope allowlist.
        if tool["binary"] == "nmap":
            if not policy.ports:
                console.print("[yellow]Scope allow.ports tanımlamıyor; Nmap çalıştırılmadı.[/yellow]")
                continue
            if not Confirm.ask(f"Nmap aktif TCP kontrolü yapacak; yalnızca scope portları {sorted(policy.ports)}. Devam?", default=False):
                console.print("[yellow]Nmap iptal edildi.[/yellow]")
                continue
            from urllib.parse import urlsplit
            host = urlsplit(target if "://" in target else f"//{target}").hostname or target
            argv = ["nmap", "-Pn", "-sT", "-T2", "--max-retries", "1", "--host-timeout", "90s", "-p", ",".join(map(str, sorted(policy.ports))), host]
            console.print(f"[yellow]Çalıştırılıyor:[/yellow] {' '.join(argv)}")
            try:
                code, stdout, stderr = asyncio.run(run_tool(argv, timeout=100))
            except Exception as exc:
                console.print(f"[red]Nmap hata:[/red] {exc}")
                continue
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            outdir = Path("data/reports")
            outdir.mkdir(parents=True, exist_ok=True)
            report_path = outdir / f"faedra_nmap_{host.replace('.', '_')}_{stamp}.json"
            report_path.write_text(json.dumps({"target": target, "scope": policy.summary(), "tool": "nmap", "argv": argv, "exit_code": code, "stdout": stdout[:12000], "stderr": stderr[:2000], "classification": "port_observation_not_vulnerability", "generated_at": datetime.now(timezone.utc).isoformat()}, indent=2, ensure_ascii=False), encoding="utf-8")
            console.print(f"[bold]Exit code:[/bold] {code}\n{stdout[:5000]}")
            console.print(f"[green]Komut kaydı:[/green] {report_path}")
            continue
        # This interactive launcher automatically runs only passive OSINT tools
        # and the bounded Nmap preset above. Other active tools remain manual.
        if tool["binary"] not in {"subfinder", "amass", "assetfinder"}:
            console.print("[yellow]Bu araç aktif/otomatik test sınıfında. Faedra komutu otomatik çalıştırmıyor; program politikasını ve kapsamı manuel doğrula.[/yellow]")
            console.print(f"[dim]Planlanan araç: {tool['binary']} | hedef: {target} | mod: {tool['mode']}[/dim]")
            continue
        if tool["binary"] == "subfinder":
            argv = ["subfinder", "-d", target, "-silent"]
        elif tool["binary"] == "amass":
            argv = ["amass", "enum", "-passive", "-d", target, "-timeout", "2"]
        else:
            argv = ["assetfinder", "--subs-only", target]
        console.print(f"[yellow]Çalıştırılıyor:[/yellow] {' '.join(argv)}")
        try:
            code, stdout, stderr = asyncio.run(run_tool(argv, timeout=120))
        except Exception as exc:
            console.print(f"[red]Araç çalıştırma hatası:[/red] {exc}")
            continue
        # Filter discovered names to explicitly in-scope names before displaying.
        valid_lines = []
        for line in stdout.splitlines():
            candidate = line.strip().lower().rstrip(".")
            try:
                policy.assert_target(candidate)
                valid_lines.append(candidate)
            except ScopeError:
                pass
        console.print(f"[bold]Exit code:[/bold] {code} | [bold]In-scope outputs:[/bold] {len(valid_lines)}")
        for value in sorted(set(valid_lines)):
            console.print(f"  [green]{value}[/green]")
        if stderr.strip():
            console.print(f"[dim]stderr: {stderr.strip()[:500]}[/dim]")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        outdir = Path("data/reports")
        outdir.mkdir(parents=True, exist_ok=True)
        report_path = outdir / f"faedra_toolrun_{target.replace('.', '_')}_{stamp}.json"
        report_path.write_text(json.dumps({"target": target, "scope": policy.summary(), "tool": tool["name"], "argv": argv, "exit_code": code, "in_scope_outputs": sorted(set(valid_lines)), "stderr": stderr[:2000], "generated_at": datetime.now(timezone.utc).isoformat()}, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"[green]Komut kaydı:[/green] {report_path}")


@app.command("scope-tools")
def scope_tools(scope_file: str = typer.Option("config/scope.example.yaml", "--scope-file", help="Scope YAML allowlist")):
    """Open a nested tool catalog filtered by explicit scope and policy."""
    scope_tools_menu(scope_file)


@app.command("recon-report")
def recon_report(
    scope_file: str = typer.Option("config/scope.example.yaml", "--scope-file", help="Scope YAML allowlist"),
    probe: bool = typer.Option(True, "--probe/--no-probe", help="Perform exactly one HTTP GET per explicitly listed target for technology fingerprints (blocked by program policy when prohibited)"),
    output_dir: str = typer.Option("data/reports", "--output-dir", help="Report output directory"),
):
    """Create a scope-derived recon plan/report; optionally perform a single low-impact HTTP fingerprint request."""
    from core.recon_catalog import build_recon_report, save_recon_report
    config = load_config()
    try:
        report = build_recon_report(scope_file, probe=probe, headers=config.scan.extra_headers, output_dir=output_dir)
        path = save_recon_report(report, output_dir)
    except ScopeError as exc:
        console.print(f"[red]Scope/recon report failed:[/red] {exc}")
        raise typer.Exit(code=2)
    table = Table(title="Scope-Based Tool Plan", box=box.ROUNDED)
    table.add_column("Category", style="cyan")
    table.add_column("Installed", justify="right")
    table.add_column("Tool / Policy status")
    for category in report["tool_plan"]:
        installed = sum(1 for tool in category["tools"] if tool["installed"])
        names = "; ".join(
            f"{tool['name']} ({tool['policy_status'] if tool['installed'] else 'not_installed'})"
            for tool in category["tools"]
        )
        table.add_row(category["category"], f"{installed}/{len(category['tools'])}", names)
    console.print(table)
    console.print(f"[green]JSON report:[/green] {path}")
    console.print(f"[green]Markdown report:[/green] {report.get('markdown_report')}")
    if probe:
        for target in report["targets"]:
            console.print(f"[bold]{target['target']}[/bold] — {target.get('technology_detection')}")
            if target.get("technologies"):
                console.print("  Technologies: " + ", ".join(target["technologies"]))
            if target.get("error"):
                console.print(f"  [yellow]{target['error']}[/yellow]")


@app.command("scope-check")
def scope_check(
    target: str = typer.Argument(..., help="Target domain, URL, or IP"),
    scope_file: Optional[str] = typer.Option(None, "--scope-file", help="YAML allowlist scope file"),
):
    """Validate whether a target is inside the configured allowlist."""
    from core.scope import ScopePolicy, ScopeError
    try:
        policy = ScopePolicy.from_file(scope_file) if scope_file else ScopePolicy.for_target(target)
        policy.assert_target(target)
    except ScopeError as exc:
        console.print(f"[red]OUT OF SCOPE / INVALID:[/red] {exc}")
        raise typer.Exit(code=2)
    console.print(f"[green]IN SCOPE:[/green] {target}")
    console.print(f"[dim]Policy: {policy.name} | Source: {policy.source}[/dim]")
    console.print_json(data=policy.summary())


@app.command()
def modules():
    """List available modules."""
    banner()
    run_modules_list()


@app.command()
def tools():
    """Show external tool availability."""
    banner()
    run_tools_status()


@app.command()
def monitor(
    target: str = typer.Argument(...),
    interval_hours: int = typer.Option(24, "--interval", "-i"),
    scope_file: Optional[str] = typer.Option(None, "--scope-file", help="YAML allowlist scope file"),
):
    """Continuous monitoring mode."""
    banner()
    console.print(f"[yellow]Continuous mode for {target} (every {interval_hours}h)[/yellow]")
    console.print("[dim]Press Ctrl+C to stop[/dim]\n")
    try:
        while True:
            asyncio.run(_run(target, profile="monitor", safe=True, scope_file=scope_file))
            console.print(f"\n[dim]Sleeping {interval_hours} hours...[/dim]\n")
            import time
            time.sleep(interval_hours * 3600)
    except KeyboardInterrupt:
        console.print("\n[green]Monitoring stopped.[/green]")


@app.command("monitor")
def monitor_multi_cmd(
    programs: str = typer.Option(..., "--programs", "-p",
        help="Comma-separated: hackerone:github,hackerone:shopify"),
    notify_webhook: str = typer.Option("", "--webhook",
        help="Discord/Slack webhook URL for new findings"),
):
    """Poll multiple programs, diff assets, notify on changes."""
    from core.monitor import ProgramMonitor

    monitor = ProgramMonitor()

    for spec in programs.split(","):
        platform, _, handle = spec.strip().partition(":")
        if not handle: continue

        typer.echo(f"[*] Checking {platform}:{handle}")
        monitor = ProgramMonitor(state_dir="data/monitor")
        try:
            # Use stored state or empty sets for diff
            diff = monitor.diff(handle, set(), set())

            if diff.new_assets or diff.new_subdomains:
                typer.echo(f"  🆕 {len(diff.new_assets)} new assets, "
                          f"{len(diff.new_subdomains)} new subs")
                for a in diff.new_assets[:5]:
                    typer.echo(f"     + {a}")
            else:
                typer.echo(f"  no changes")
            # Save current state (empty for now - will be populated on next run)
            monitor.update(handle, set(), set())
        except Exception as e:
            typer.echo(f"  ❌ {e}")


@app.command()
def dashboard(
    host: str = typer.Option("1210.0.0.1", "--host"),
    port: int = typer.Option(8787, "--port"),
):
    """Start the local web dashboard."""
    banner()
    import dashboard as dash
    dash.HOST = host
    dash.PORT = port
    dash.main()


@app.command()
def api(
    host: str = typer.Option("1210.0.0.1", "--host", help="Use 0.0.0.0 only with FAEDRA_API_TOKEN set"),
    port: int = typer.Option(8765, "--port"),
):
    """Start the authenticated Faedra API for desktop/mobile clients."""
    import uvicorn
    from api_server import app as api_app
    if host not in {"1210.0.0.1", "localhost", "::1"} and not __import__("os").environ.get("FAEDRA_API_TOKEN"):
        raise typer.BadParameter("Non-local API binding requires FAEDRA_API_TOKEN to be configured")
    console.print(f"[cyan]Faedra API:[/cyan] http://{host}:{port}")
    uvicorn.run(api_app, host=host, port=port, log_level="info")


@app.command()
def desktop(
    host: str = typer.Option("1210.0.0.1", "--host"),
    port: int = typer.Option(8765, "--port"),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not open a browser window"),
):
    """Launch the Faedra Pro desktop console in the default browser."""
    import threading
    import time
    import webbrowser
    import urllib.request
    import uvicorn
    from api_server import app as api_app

    if host not in {"1210.0.0.1", "localhost", "::1"} and not __import__("os").environ.get("FAEDRA_API_TOKEN"):
        raise typer.BadParameter("Non-local API binding requires FAEDRA_API_TOKEN to be configured")

    url_host = "1210.0.0.1" if host in {"0.0.0.0", "::"} else host
    url = f"http://{url_host}:{port}/"
    config = uvicorn.Config(api_app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(50):
        if not thread.is_alive():
            raise typer.Exit(code=1)
        try:
            with urllib.request.urlopen(url + "api/health", timeout=0.5):
                break
        except Exception:
            time.sleep(0.2)
    else:
        raise typer.Exit("Faedra API did not start in time")
    console.print(f"[cyan]Faedra Pro Desktop:[/cyan] {url}")
    if not no_browser:
        webbrowser.open(url)
    try:
        while thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        console.print("\n[yellow]Faedra desktop shutting down…[/yellow]")
        server.should_exit = True
        thread.join(timeout=5)


@app.command("submit")
def submit_cmd(
    report_json: str = typer.Argument(..., help="JSON report from data/reports/"),
    platform: str = typer.Option("hackerone", "--platform", "-p"),
    output: str = typer.Option("data/submissions", "--output", "-o"),
):
    """Convert findings in JSON report to HackerOne-ready markdown drafts."""
    import json
    from pathlib import Path
    from core.models import Finding, Severity
    from core.submission import render_hackerone, render_bugcrowd, render_intigriti

    data = json.loads(Path(report_json).read_text())
    out_path = Path(output)
    out_path.mkdir(parents=True, exist_ok=True)
    renderer = {"hackerone": render_hackerone, "bugcrowd": render_bugcrowd,
                "intigriti": render_intigriti}.get(platform, render_hackerone)

    count = 0
    for result in data.get("results", []):
        for fdata in result.get("findings", []):
            if fdata.get("severity", "").lower() in ("info", "unknown", "none"):
                continue
            f = Finding(**{k: v for k, v in fdata.items() if k in Finding.__annotations__})
            md = renderer(f)
            safe = "".join(c if c.isalnum() else "_" for c in f.title)[:60]
            (out_path / f"{safe}.md").write_text(md, encoding="utf-8")
            count += 1

    typer.echo(f"✅ {count} submission drafts → {out_path}/")


@app.command("diagnostics")
def diagnostics_cmd():
    """Summarize local persisted scan history and module errors."""
    from core.intelligence import diagnostics
    records = []
    for path in Path("data/api_scans").glob("*.json"):
        try:
            records.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    result = diagnostics(records)
    table = Table(title="Faedra Diagnostics", box=box.ROUNDED)
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    for key in ("scan_records", "completed_scans_analyzed", "module_errors_in_completed_scans", "stored_findings", "stored_asset_observations"):
        table.add_row(key.replace("_", " ").title(), str(result[key]))
    console.print(table)
    console.print("[dim]Stored-record diagnostics do not establish target security.[/dim]")


@app.command("asset-graph")
def asset_graph_cmd(
    output: Path = typer.Option(Path("data/reports/asset-graph.json"), "--output", help="JSON output path"),
):
    """Export the historical asset graph from stored API scan results."""
    from core.intelligence import build_asset_graph
    records = []
    for path in Path("data/api_scans").glob("*.json"):
        try:
            records.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    graph = build_asset_graph(records)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(graph, indent=2), encoding="utf-8")
    console.print(f"[green]Asset graph exported:[/green] {output} · {graph['summary']['nodes']} nodes / {graph['summary']['edges']} edges")


@app.command("compare")
def compare_cmd(
    older_id: str = typer.Argument(..., help="Older completed API scan ID"),
    newer_id: str = typer.Argument(..., help="Newer completed API scan ID"),
):
    """Compare findings in two persisted API scans."""
    from core.intelligence import compare_scans
    records = {}
    for path in Path("data/api_scans").glob("*.json"):
        try:
            row = json.loads(path.read_text(encoding="utf-8"))
            records[str(row.get("id"))] = row
        except (OSError, json.JSONDecodeError):
            continue
    if older_id not in records or newer_id not in records:
        raise typer.BadParameter("Both scan IDs must exist in data/api_scans")
    if records[older_id].get("status") != "completed" or records[newer_id].get("status") != "completed":
        raise typer.BadParameter("Only completed scans can be compared")
    result = compare_scans(records[older_id], records[newer_id])
    console.print(Panel.fit(json.dumps(result["counts"], indent=2), title="Scan comparison"))
    console.print("[dim]A finding absent from the newer scan is not proof of remediation.[/dim]")



@app.command("threat-import")
def threat_import_cmd(input_file: Path = typer.Argument(..., exists=True, readable=True)):
    """Import an operator-provided normalized CVE/KEV/EPSS JSON feed (offline)."""
    from core.threat_intel import normalize_feed
    payload = json.loads(input_file.read_text(encoding="utf-8"))
    rows = normalize_feed(payload)
    output = Path("data/threat_intel.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"items": rows, "source_file": input_file.name}, indent=2), encoding="utf-8")
    console.print(f"[green]Imported {len(rows)} valid CVE records:[/green] {output}")


@app.command("threat-correlate")
def threat_correlate_cmd(output: Path = typer.Option(Path("data/reports/threat-correlation.json"), "--output")):
    """Correlate stored findings with the locally imported threat feed."""
    from core.threat_intel import normalize_feed, correlate_findings
    feed_path = Path("data/threat_intel.json")
    if not feed_path.is_file():
        raise typer.BadParameter("No local threat feed. Run threat-import first.")
    feed = normalize_feed(json.loads(feed_path.read_text(encoding="utf-8")))
    records = []
    for path in Path("data/api_scans").glob("*.json"):
        try: records.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError): continue
    result = correlate_findings(records, feed)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    console.print(f"[green]{result['match_count']} threat matches exported:[/green] {output}")


@app.command("remediation-plan")
def remediation_plan_cmd(output: Path = typer.Option(Path("data/reports/remediation-plan.json"), "--output")):
    """Generate advisory remediation steps for stored findings; no changes are applied."""
    from core.remediation import build_remediation_plan
    records = []
    for path in Path("data/api_scans").glob("*.json"):
        try: records.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError): continue
    result = build_remediation_plan(records)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    console.print(f"[green]{result['count']} advisory items exported:[/green] {output}")


@app.command("trust-score")
def trust_score_cmd(metrics_file: Path = typer.Argument(..., exists=True, readable=True)):
    """Calculate a trust score only from complete, measured benchmark metrics."""
    from core.trust_score import calculate_trust_score
    result = calculate_trust_score(json.loads(metrics_file.read_text(encoding="utf-8")))
    console.print(Panel.fit(json.dumps(result, indent=2), title="Faedra Trust Score"))
    if result.get("status") != "measured":
        raise typer.Exit(code=2)


@app.command("lab-list")
def lab_list_cmd():
    """List local-only Purple Team validation scenarios (catalogue, not execution)."""
    from core.purple_lab import list_scenarios
    console.print_json(json.dumps(list_scenarios()))


@app.command("plugin-validate")
def plugin_validate_cmd(manifest_file: Path = typer.Argument(..., exists=True, readable=True)):
    """Validate a plugin manifest without importing or executing plugin code."""
    from core.plugin_sdk import validate_manifest
    try:
        result = validate_manifest(json.loads(manifest_file.read_text(encoding="utf-8")))
    except (ValueError, json.JSONDecodeError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print_json(json.dumps(result))

@app.command()
def version():
    """Show version info."""
    config = load_config()
    console.print(f"[bold]{config.app.name}[/bold] v{config.app.version}")
    console.print(f"Author: {config.app.author}")


@app.command(name="menu")
def menu_cmd():
    """Open interactive menu."""
    interactive_loop()


async def _run(
    target: str,
    profile: str = "quick",
    safe: bool = True,
    module_names: Optional[List[str]] = None,
    scope_file: Optional[str] = None,
    scope_policy: Optional[ScopePolicy] = None,   # ← EKLE
):
    config = load_config()
    config.app.safe_mode = bool(safe)

    console.print(
        "[yellow]Reminder:[/yellow] Only scan systems you are [bold]authorized[/bold] to test.\n"
    )

    tracker = CommandTracker()
    # Orchestrator scope_policy destekliyorsa geçir; desteklemiyorsa yorum satırı
    orch = Orchestrator(config, command_tracker=tracker)  # scope_policy=scope_policy  # desteklenmiyor
    try:
        job: ScanJob = await orch.run_job(
            target=target,
            profile=profile,
            module_names=module_names,
            scope_file=scope_file,
            scope_policy=scope_policy,
        )
    except ScopeError as exc:
        console.print(f"[red]Scope validation failed:[/red] {exc}")
        raise typer.Exit(code=2)

    _print_summary(job)
    _save_json(job)

    try:
        html_path = generate_html_report(job, config.paths.reports_dir, command_tracker=tracker)
        console.print(f"[green]HTML report:[/green] {html_path}")
    except Exception as e:
        console.print(f"[yellow]HTML report failed:[/yellow] {e}")

    try:
        pdf_path = generate_pdf_report(job, config.paths.reports_dir, command_tracker=tracker)
        if pdf_path:
            console.print(f"[green]PDF report:[/green]  {pdf_path}")
        else:
            console.print("[dim]PDF skipped (reportlab not installed)[/dim]")
    except Exception as e:
        console.print(f"[yellow]PDF report failed:[/yellow] {e}")


async def _run_batch(
    targets: List[str],
    profile: str = "bugbounty",
    safe: bool = True,
    module_names: Optional[List[str]] = None,
    scope_policy: Optional[ScopePolicy] = None,
    concurrency: int = 5,
):
    """Run multiple in-scope jobs in one event loop with a shared global HTTP limiter."""
    from datetime import datetime, timezone
    from utils.http import RateLimiter, request_interval

    if scope_policy is None:
        raise ScopeError("Batch mode requires an explicit scope policy")
    for target in targets:
        scope_policy.assert_target(target)

    config = load_config()
    config.app.safe_mode = bool(safe)
    # The limiter is shared across all target workers and all module HTTP clients.
    # Default config currently limits the whole batch to <=2.5 req/s with jitter.
    shared_interval = request_interval(config)
    shared_limiter = RateLimiter(shared_interval, jitter_ratio=0.15)
    semaphore = asyncio.Semaphore(max(1, min(int(concurrency), 20)))

    async def scan_one(target: str):
        async with semaphore:
            tracker = CommandTracker()
            from core.config import get_profile_modules
            selected = module_names if module_names is not None else get_profile_modules(config, profile)
            selected = prioritize_modules(target, selected, config.modules if module_names is None else None)
            orchestrator = Orchestrator(config, request_limiter=shared_limiter, command_tracker=tracker)
            try:
                job = await orchestrator.run_job(
                    target=target, profile=profile, module_names=selected, scope_policy=scope_policy,
                )
            except ScopeError as exc:
                console.print(f"[red]Skipped out-of-scope target {target}:[/red] {exc}")
                return {"target": target, "status": "scope_rejected", "error": str(exc)}
            _print_summary(job)
            _save_json(job)
            try:
                html_path = generate_html_report(job, config.paths.reports_dir, command_tracker=tracker)
                console.print(f"[green]HTML report:[/green] {html_path}")
            except Exception as exc:
                console.print(f"[yellow]HTML report failed for {target}:[/yellow] {exc}")
            try:
                pdf_path = generate_pdf_report(job, config.paths.reports_dir, command_tracker=tracker)
                if pdf_path:
                    console.print(f"[green]PDF report:[/green] {pdf_path}")
            except Exception as exc:
                console.print(f"[yellow]PDF report failed for {target}:[/yellow] {exc}")
            return job

    jobs_or_errors = await asyncio.gather(*(scan_one(target) for target in targets), return_exceptions=True)
    jobs = [item for item in jobs_or_errors if isinstance(item, ScanJob)]
    errors = [
        {"target": targets[index], "status": "failed", "error": str(item)}
        for index, item in enumerate(jobs_or_errors) if isinstance(item, BaseException)
    ]
    errors.extend(item for item in jobs_or_errors if isinstance(item, dict))

    clusters = build_campaign_clusters(jobs)
    batch_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    reports_dir = Path(config.paths.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "batch_id": batch_id,
        "profile": profile,
        "safe_mode": safe,
        "concurrency": concurrency,
        "global_request_interval_seconds": shared_interval,
        "global_rate_limit_rps_ceiling": round(1.0 / shared_interval, 3) if shared_interval > 0 else None,
        "global_rate_limit_jitter_ratio": 0.15,
        "scope": scope_policy.summary(),
        "target_count": len(targets),
        "completed_jobs": len(jobs),
        "failed_targets": errors,
        "campaign_clusters": clusters,
        "jobs": [job.model_dump(mode="json") for job in jobs],
        "note": "Campaign clusters are similarity groupings, not proof of one shared root cause. Per-target findings are retained.",
    }
    batch_path = reports_dir / f"faedra_batch_{batch_id}.json"
    batch_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path = reports_dir / f"faedra_batch_{batch_id}.md"
    lines = [f"# Faedra Batch Report — {batch_id}", "", f"- Profile: {profile}",
             f"- Safe mode: {safe}", f"- Targets: {len(targets)}", f"- Completed jobs: {len(jobs)}",
             f"- Failed targets: {len(errors)}", f"- Campaign similarity clusters: {len(clusters)}", "", "## Target results", ""]
    for job in jobs:
        lines.append(f"- **{job.target}** — {job.status}; findings={job.summary.get('total_findings', 0)}; assets={job.summary.get('total_assets', 0)}")
    for error in errors:
        lines.append(f"- **{error['target']}** — {error['status']}: {error.get('error', '')}")
    lines.extend(["", "## Cross-target similarity clusters", ""])
    for cluster in clusters:
        lines.append(f"- {cluster['cluster_key']} — {cluster['target_count']} targets / {cluster['observation_count']} observations")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    console.print(f"\n[bold green]Batch complete:[/bold green] {len(jobs)}/{len(targets)} jobs")
    console.print(f"[green]Batch JSON:[/green] {batch_path}")
    console.print(f"[green]Batch Markdown:[/green] {md_path}")
    console.print(f"[cyan]Cross-target similarity clusters:[/cyan] {len(clusters)}")


def _print_summary(job: ScanJob):
    console.print()
    table = Table(title="Scan Summary", box=box.DOUBLE_EDGE)
    table.add_column("Metric", style="bold")
    table.add_column("Value", style="green")
    s = job.summary
    table.add_row("Target", job.target)
    table.add_row("Profile", job.profile)
    table.add_row("Scope", job.scope_summary.get("name", "Single target"))
    table.add_row("Modules run", str(s.get("modules_run", 0)))
    table.add_row("Successful", str(s.get("successful_modules", 0)))
    table.add_row("Total assets", str(s.get("total_assets", 0)))
    findings = [finding for result in job.results for finding in result.findings]
    counts = {severity: sum(f.severity.value == severity for f in findings)
              for severity in ("critical", "high", "medium", "low", "info", "unknown")}
    candidates = sum(counts[key] for key in ("critical", "high", "medium", "low"))
    table.add_row("LOW–CRITICAL finding candidates", str(candidates))
    table.add_row("INFO/UNKNOWN indicators (not report-ready)", str(counts["info"] + counts["unknown"]))
    for key in ("critical", "high", "medium", "low"):
        if counts[key]:
            table.add_row(f"Finding candidates ({key.upper()})", str(counts[key]))
    console.print(table)

    candidate_findings = [f for f in findings if f.severity.value in {"critical", "high", "medium", "low"} and not is_noise_finding(f)]
    info_findings = [f for f in findings if f.severity.value in {"info", "unknown"} and not is_noise_finding(f)]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    if candidate_findings:
        console.print("\n[bold]LOW–CRITICAL Finding Candidates[/bold]")
        for f in sorted(candidate_findings, key=lambda x: order.get(x.severity.value, 9))[:12]:
            color = {"critical": "red", "high": "bright_red", "medium": "yellow", "low": "blue"}.get(f.severity.value, "white")
            console.print(f"  [{color}][{f.severity.value.upper()}][/{color}] [{f.status.value.upper()}] {f.title}  [dim]({f.module} → {f.asset})[/dim]")
    if info_findings:
        console.print("\n[bold dim]INFO / UNKNOWN indicators — validate impact before treating as vulnerabilities[/bold dim]")
        for f in info_findings[:12]:
            console.print(f"  [dim][{f.severity.value.upper()}] {f.title}  ({f.module} → {f.asset})[/dim]")


def _save_json(job: ScanJob):
    reports_dir = Path("data/reports")
    reports_dir.mkdir(parents=True, exist_ok=True)
    ts = utc_now().strftime("%Y%m%d_%H%M%S")
    safe_target = "".join(c if c.isalnum() or c in "-_." else "_" for c in job.target)[:60]
    path = reports_dir / f"faedra_{safe_target}_{ts}.json"
    path.write_text(json.dumps(job.model_dump(), indent=2, default=str), encoding="utf-8")
    console.print(f"\n[green]JSON report:[/green] {path}")



@app.command("benchmark")
def benchmark_cmd():
    """Run deterministic synthetic regression fixtures; no network activity."""
    from core.benchmark import run_benchmark
    result = run_benchmark()
    console.print_json(json.dumps(result))
    if result["failed"]:
        raise typer.Exit(code=1)

@app.command("pipeline-trust-score")
def pipeline_trust_score_cmd():
    """Measure stored scan-pipeline evidence quality; not target security."""
    from core.trust import calculate_trust
    records = []
    history = Path("data/api_scans")
    if history.exists():
        for path in history.glob("*.json"):
            try:
                records.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
    console.print_json(json.dumps(calculate_trust(records)))


@app.command("self-assessment")
def self_assessment_cmd(output: Path = typer.Option(Path("data/reports/self-assessment.json"), "--output", "-o")):
    """Run local module, dependency, and security-control health probes."""
    from core.self_assessment import run_self_assessment
    from core.report_export import write_report
    orch = Orchestrator()
    result = run_self_assessment(root=Path.cwd(), modules=orch.modules.values(),
                                  orchestrator_health=orch.get_module_health())
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False))
    console.print(f"\n[bold]Report:[/bold] {output}")
    if result["status"] != "healthy" or orch.module_load_errors:
        raise typer.Exit(code=1)


@app.command("sast")
def sast_cmd(project_root: Path = typer.Argument(..., exists=True, file_okay=False),
             ruleset: Path = typer.Option(Path("rules/sast/faedra-polyglot.yml"), "--ruleset", "-r", exists=True, file_okay=True),
             output: Path = typer.Option(Path("data/reports/sast.json"), "--output", "-o")):
    """Run Semgrep against a local project using an operator-supplied local ruleset."""
    from core.sast_engine import run_semgrep
    from core.report_export import write_report
    result = run_semgrep(project_root, ruleset)
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False))
    console.print(f"\n[bold]Report:[/bold] {output}")
    if result.get("status") not in {"completed", "unavailable"}:
        raise typer.Exit(code=1)


@app.command("dast-baseline")
def dast_baseline_cmd(urls_file: Path = typer.Argument(..., exists=True, dir_okay=False),
                     scope_file: Path = typer.Option(..., "--scope", "-s", exists=True, dir_okay=False),
                     output: Path = typer.Option(Path("data/reports/dast-baseline.json"), "--output", "-o")):
    """Run read-only GET security-header checks against explicitly scoped URLs."""
    from core.dast_engine import assess_endpoints
    from core.report_export import write_report
    scope = ScopePolicy.from_file(scope_file)
    urls = [line.strip() for line in urls_file.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]
    for url in urls:
        scope.assert_target(url)
    result = asyncio.run(assess_endpoints(urls, scope))
    result["scope"] = scope.summary()
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False))
    console.print(f"\n[bold]Report:[/bold] {output}")


@app.command("iac-scan")
def iac_scan_cmd(project_root: Path = typer.Argument(..., exists=True, file_okay=False),
                framework: str = typer.Option("all", "--framework"),
                output: Path = typer.Option(Path("data/reports/iac-scan.json"), "--output", "-o")):
    """Run local Checkov IaC checks; no cloud API or infrastructure changes."""
    from core.iac_security import scan_iac
    from core.report_export import write_report
    result = scan_iac(project_root, framework=framework)
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False))
    console.print(f"\n[bold]Report:[/bold] {output}")
    if result.get("status") not in {"completed", "unavailable"}:
        raise typer.Exit(code=1)


@app.command("attack-paths")
def attack_paths_cmd(graph_file: Path = typer.Argument(..., exists=True, dir_okay=False),
                     output: Path = typer.Option(Path("data/reports/attack-paths.json"), "--output", "-o")):
    """Analyze operator-supplied asset/identity graph relationships offline."""
    from core.attack_paths import analyze_attack_paths
    from core.report_export import write_report
    payload = json.loads(graph_file.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("nodes"), list) or not isinstance(payload.get("edges"), list):
        raise typer.BadParameter("Graph JSON must contain nodes[] and edges[]")
    result = analyze_attack_paths(payload["nodes"], payload["edges"])
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False))
    console.print(f"\n[bold]Report:[/bold] {output}")


@app.command("iam-audit")
def iam_audit_cmd(aws: Optional[Path] = typer.Option(None, "--aws", exists=True, dir_okay=False),
                 azure: Optional[Path] = typer.Option(None, "--azure", exists=True, dir_okay=False),
                 gcp: Optional[Path] = typer.Option(None, "--gcp", exists=True, dir_okay=False),
                 output: Path = typer.Option(Path("data/reports/iam-audit.json"), "--output", "-o")):
    """Analyze supplied AWS/Azure/GCP IAM JSON exports offline; no cloud calls."""
    if not any((aws, azure, gcp)):
        raise typer.BadParameter("Provide at least one of --aws, --azure or --gcp")
    from core.iam_analysis import analyze_iam_documents
    from core.report_export import write_report
    result = analyze_iam_documents(aws=aws, azure=azure, gcp=gcp)
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False))
    console.print(f"\n[bold]Report:[/bold] {output}")


@app.command("cloud-inventory")
def cloud_inventory_cmd(provider: str = typer.Argument(..., help="aws, azure or gcp"),
                        output: Path = typer.Option(Path("data/reports/cloud-inventory.json"), "--output", "-o")):
    """Collect read-only cloud inventory through official SDK credential chains."""
    from core import cloud_connectors
    from core.report_export import write_report
    providers = {"aws": cloud_connectors.inventory_aws,
                 "azure": cloud_connectors.inventory_azure,
                 "gcp": cloud_connectors.inventory_gcp}
    if provider.lower() not in providers:
        raise typer.BadParameter("provider must be aws, azure or gcp")
    result = providers[provider.lower()]()
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False, default=str))
    if result.get("status") != "connected":
        raise typer.Exit(code=1)


@app.command("ad-inventory")
def ad_inventory_cmd(output: Path = typer.Option(Path("data/reports/ad-inventory.json"), "--output", "-o"),
                     max_entries: int = typer.Option(1000, "--max-entries", min=1, max=5000)):
    """Collect read-only Active Directory user inventory over verified LDAPS."""
    from core.active_directory import inventory_active_directory
    from core.report_export import write_report
    result = inventory_active_directory(max_entries=max_entries)
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False, default=str))
    if result.get("status") != "connected":
        raise typer.Exit(code=1)


@app.command("iast-status")
def iast_status_cmd():
    """Show Python IAST instrumentation coverage and limitations."""
    from core.iast_runtime import iast_status
    console.print_json(json.dumps(iast_status(), ensure_ascii=False))


@app.command("dast-authenticated")
def dast_authenticated_cmd(urls_file: Path = typer.Argument(..., exists=True, dir_okay=False),
                           scope_file: Path = typer.Option(..., "--scope", "-s", exists=True, dir_okay=False),
                           storage_state: Path = typer.Option(..., "--storage-state", exists=True, dir_okay=False),
                           max_pages: int = typer.Option(20, "--max-pages", min=1, max=100),
                           output: Path = typer.Option(Path("data/reports/dast-authenticated.json"), "--output", "-o")):
    """Run same-origin, read-only browser assessment using a local Playwright session state."""
    from core.authenticated_dast import authenticated_browser_assessment
    from core.report_export import write_report
    scope = ScopePolicy.from_file(scope_file)
    urls = [line.strip() for line in urls_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]
    result = asyncio.run(authenticated_browser_assessment(
        urls, scope, storage_state_path=storage_state, max_pages=max_pages))
    result["scope"] = scope.summary()
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False))
    if result.get("status") != "completed":
        raise typer.Exit(code=1)


@app.command("intel-refresh")
def intel_refresh_cmd(cve_file: Optional[Path] = typer.Option(None, "--cves", exists=True, dir_okay=False),
                       components_file: Optional[Path] = typer.Option(None, "--components", exists=True, dir_okay=False),
                       advisory_file: Optional[Path] = typer.Option(None, "--advisories", exists=True, dir_okay=False),
                       output: Path = typer.Option(Path("data/reports/intel-refresh.json"), "--output", "-o")):
    """Refresh CISA KEV, EPSS/NVD, OSV package and GitHub advisory intelligence."""
    from core.intel_scheduler import ThreatIntelScheduler
    from core.report_export import write_report
    cves = []
    if cve_file:
        cves = [x.strip().upper() for x in cve_file.read_text(encoding="utf-8").splitlines()
                if x.strip() and not x.lstrip().startswith("#")]
    components = []
    if components_file:
        try:
            components = json.loads(components_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise typer.BadParameter("--components must contain a JSON array") from exc
        if not isinstance(components, list):
            raise typer.BadParameter("--components must contain a JSON array")
    advisories = []
    if advisory_file:
        advisories = [x.strip().upper() for x in advisory_file.read_text(encoding="utf-8").splitlines()
                      if x.strip() and not x.lstrip().startswith("#")]
    result = asyncio.run(ThreatIntelScheduler().refresh_once(
        cve_ids=cves, components=components, advisory_ids=advisories))
    write_report(output, result)
    console.print_json(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    app()
