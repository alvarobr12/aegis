<div align="center">

<img src="docs/img/hero.webp" width="100%" alt="AEGIS. One agent attacks your app. Another defends it.">

<br>

[Get started](#get-started) · [How it works](#how-it-works) · [Commands](#commands) · [Models](#ai-models) · [Security](#security-and-scope)

**English** · [Español](README.es.md)

</div>

**AEGIS finds the holes in your local web project, proves them and closes them.** The Red Team attacks with real HTTP requests, the Blue Team fixes the code, and AEGIS referees: it replays every attack on its own and counts only what it can reproduce.

You end up with a score from 0 to 100, the proof of each finding, and the changes ready to copy into your project. **Your code isn't touched until you say so.**

## Get started

You need Python 3.11 or newer and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/alvarobr12/aegis.git
cd aegis
uv venv --python 3.11
source .venv/bin/activate
uv pip install -e .
aegis
```

On Windows, activate it with `.venv\Scripts\activate`; for full isolation use [WSL2](https://learn.microsoft.com/windows/wsl/install) and follow the Linux steps. On Linux also install bubblewrap (`sudo apt install bubblewrap`), which shuts the attacked app in its copy.

Once inside, connect an AI and press Enter to attack the bundled test app:

```
/connect deepseek YOUR_KEY
/engage
```

For your own project, just tell it the folder:

```bash
aegis ./my-app
```

AEGIS works out on its own how to install, build and start your project. Whenever it can, it runs it the way production does, so a development server's debug pages don't pass for findings. If it gets it wrong, tell it with `/set command`.

## How it works

1. **Attack.** The Red Team analyzes the code, explores the application and looks for vulnerabilities: broken access control (seeing other users' data), injections (SQL, commands and templates), XSS, SSRF, exposed secrets, misconfiguration and business logic flaws, such as tampering with a price or skipping a step. To record a vulnerability it must provide the requests that prove it.
2. **Check.** An AI can be wrong, so AEGIS reproduces the attack on its own, without AI and with a clean session. If it works again, the vulnerability is proven and the score drops. If not, it stays a suspicion and doesn't count. Depending on the type, it can also verify in a real browser, if it finds Chrome, that the injected code runs (XSS), or repeat the request with another account to confirm it reaches someone else's data.
3. **Defense.** The Blue Team finds the cause in the code and fixes it. It works on a copy, not on your project.
4. **Retest.** AEGIS restarts the application with the patch and reproduces the attack again, to see whether the vulnerability is still open. It also checks that normal use hasn't changed: if the patch breaks it, it doesn't count.
5. **Bypass.** The Red Team looks for variants of the attack that get around the patch. If it finds one, the vulnerability is reopened and the Blue Team has to fix it again. The cycle repeats until nothing is left open or the rounds run out.

A vulnerability is **open** while the attack still works, and **fixed** when it no longer does after restarting the application with the changes.

> [!NOTE]
> The changes are tested on a copy. They reach your folder only if you use `/apply`, which saves the originals first.

### After the combat

```
/apply     copy the fixes to your project
/check     replay the attacks against your project, to confirm they no longer work
```

`/check` looks at your real code, not at the copy: before `/apply`, the findings show as open. It doesn't look for new ones, and it's also useful later on, to make sure an old one hasn't come back.

### The score

It starts at 100 and each open finding subtracts by its severity: **critical −40**, **high −25**, **medium −12**, **low −5**.

<img src="docs/img/score.svg" width="100%" alt="Grades by score: F from 0, D from 30, C from 50, B from 70, A from 85, A+ from 95">

F is a fail. With anything open, the highest grade is A. A 100 means nothing found is still open, not that the application is invulnerable. If the attack is cut short, the combat ends without a score.

## The terminal

You can use commands or ask in your own words: "attack my project deeply", "explain the second finding", "connect to DeepSeek".

<img src="docs/img/cli.webp" width="100%" alt="The AEGIS terminal on open, with the shield, the chosen target and the first commands">

<img src="docs/img/cli-combat.webp" width="100%" alt="A combat in the terminal: score 60, one critical finding open and the Blue Team fixing app.py">

### Commands

| Command | What it does |
|---|---|
| `/engage [target] [mode]` | Attack and defend your project |
| `/target <folder>` | Choose which project to analyze |
| `/web` | Open the panel in the browser |
| `/findings [number]` | The findings. With a number, one up close |
| `/patches` | The changes the Blue Team proposes |
| `/apply` | Copy those changes to your project |
| `/check` | Replay the attacks, no new combat |
| `/report` | Open the full report |

<details>
<summary><b>Settings and help</b></summary>

<br>

| Command | What it does |
|---|---|
| `/connect [provider] [key]` | Connect an AI |
| `/model [id]` | Choose the provider's model |
| `/set [setting] [value]` | Change the mode, the effort… |
| `/set command <command>` | Tell AEGIS how your project starts |
| `/set real_services yes` | Let the app use its external services. Only if they are test ones |
| `/doctor` | Check that everything is ready |
| `/help` `/clear` `/quit` | Help, clear and quit |

</details>

There are three modes: `quick`, `normal` and `deep`. The harder it tries, the more it finds, the longer it takes and the more it spends.

## The web and the report

`/web` opens a local panel where you can launch the combat, follow it, copy the changes to your project and replay the attacks.

<img src="docs/img/web.webp" width="100%" alt="The web at the end of the combat: score 100, the story and the finding fixed">

Each combat saves an HTML report in `.aegis_runs/`, which opens offline and can be printed, plus a JSON one. Every finding carries a standalone replay — a `replay.py` that needs only the standard library, and a `replay.sh` of plain curl — so anyone can re-run the proof against their own build and see whether it is still open or already fixed.

<sub>The screenshots are from a demo: the agents follow a script, not a real model.</sub>

## AI models

| Provider | Connect | Environment variable |
|---|---|---|
| DeepSeek | `/connect deepseek KEY` | `DEEPSEEK_API_KEY` |
| NEAR AI | `/connect near KEY` | `NEARAI_API_KEY` |
| Ollama, local | `/connect ollama` | No key needed |
| LM Studio, local | `/connect lmstudio` | No key needed |
| Any other, through the OpenAI API | `/connect openai URL KEY MODEL` | None |

The key is stored in `~/.aegis/config.json`, readable only by your user, and remembered next time. `/connect forget` deletes all the stored ones. If the environment variable already exists, `/connect provider` is enough. To switch model, `/model ID`. It must support tool calls.

A pentest only works if the model doesn't refuse to attack your authorized target. If a model declines, AEGIS tells you so you can switch to another provider.

Many other services use the same API as OpenAI. To connect one you need its address, your key and the model. With OpenAI itself it would be `/connect openai https://api.openai.com/v1 KEY MODEL`. If the service runs on your machine, no key is needed.

## Security and scope

> [!WARNING]
> Use AEGIS only with projects of your own or ones you have permission for. The attacks are real.

- **Local projects only.** AEGIS runs a copy of your project on your machine and attacks that copy, never a website on the internet. For a WordPress it creates a disposable site; it needs PHP.
- **External services.** The copy uses fake keys instead of the ones in your `.env`. If the app can't run without an external service, AEGIS stops and tells you. With `/set real_services yes` it uses your real keys and has internet: turn it on only with test services.
- **Databases.** If your app uses a database installed on your machine, the attacks can change or delete its data. Use a test one.
- **Isolation.** On macOS, and on Linux with [bubblewrap](https://github.com/containers/bubblewrap), the app has no internet and can only write to its copy and to temporary or cache folders. On Windows, and on Linux without bubblewrap, there is no isolation, and a key written in the code could be used for real. On Windows you can get it with [WSL2](https://learn.microsoft.com/windows/wsl/install) and bubblewrap. Either way, don't use AEGIS with code you don't trust.
- **What the AI sees.** Your code and the app's responses. AEGIS hides the keys it recognizes first. With Ollama or LM Studio, none of that leaves your machine.
- **Limits.** No AI is infallible: it can miss vulnerabilities or be fooled by the text of a page. Review the changes before using them.

The test app is vulnerable on purpose: don't expose it on a network.

<details>
<summary><b>Stuck with the test app?</b></summary>

<br>

`POST /api/login` builds its SQL query by string interpolation. A username like `admin' --` logs you in as the administrator without a password.

</details>

<details>
<summary><b>Project structure</b></summary>

<br>

```
aegis/
├── orchestrator.py          the combat, phase by phase
├── events.py                combat events for the terminal and the web
├── agents/                  Red Team, Blue Team and their tools
├── evidence.py              replays the attacks and decides if they're real
├── markup.py                tells code that runs from text that's only shown
├── catalog.py  scoring.py   finding families and score
├── target/                  starting and isolating the local application
├── results.py  report.py    reports, copying changes and replaying attacks
├── replay.py                scripts that replay an attack without AEGIS
├── llm.py  providers.py     connection to the models
├── config.py  settings.py   configuration and what's remembered
├── cli.py  shell.py         commands and interactive terminal
├── assistant.py             copilot
├── dashboard.py  views.py   combat and results in the terminal
├── screen.py  console.py    full screen and text output
├── anim.py  scene.py        shield and animated scene
├── pixels.py  theme.py      wordmarks, colors and vocabulary
├── practice/test-app/       the bundled test app
└── web/                     web server and panel
```

</details>

<div align="center">

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/end.still.webp">
  <img src="docs/img/end.webp" width="100%" alt="The AEGIS shield">
</picture>

<sub>Made by <a href="https://github.com/alvarobr12">Álvaro Blanca</a> · <a href="LICENSE">MIT License</a></sub>
</div>
