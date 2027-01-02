<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/devflow-logo-dark.svg">
    <img src="docs/assets/devflow-logo.svg" alt="devflow, by devpit.app" width="420">
  </picture>
</p>

<p align="center">
  Um fluxo de engenharia guiado por evidência para agentes de código, como servidor MCP e plugin.
</p>

<p align="center">
  <a href="README.md">English</a> &middot; <b>Português</b>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/assets/devflow-flow-attack-narrow.svg">
    <img src="docs/assets/devflow-flow-attack.svg" alt="briefing, contexto, plano, execução, revisão, ataque quando devido (testes de exploit num sandbox sem rede), conclusão; pronto só quando as checagens passam depois da última mudança, todo critério de aceite está provado, a revisão não tem achados bloqueantes e nenhum exploit confirmado está aberto" width="100%">
  </picture>
</p>

O trabalho está pronto quando a evidência diz, não quando o agente diz:
checagens verdes depois da última mudança, cada critério de aceite provado
por um teste ou um arquivo de prova, uma revisão que não bloqueia nada e
nenhum exploit confirmado em aberto. Configuração, work items e as execuções
deles ficam no seu projeto, em `.devflow/`; as execuções ficam fora do git.

## Instalação

```sh
curl -fsSL https://raw.githubusercontent.com/jholhewres/devflow/main/install.sh | sh
devflow setup
```

O instalador confere o checksum da release, e a assinatura quando o minisign
está instalado, e registra o devflow nas CLIs de agente e IDEs que
encontrar. O `devflow setup`, rodado no seu projeto, escreve o
`.devflow/devflow.yaml` e liga o devflow depois do seu sim; o `devflow
doctor` confere. Depois o devflow se mantém atualizado sozinho, só com
releases assinadas. Opções e atualização: [docs/install.md](docs/install.md)
(em inglês).

No Windows, no PowerShell, com o [Git for Windows](https://git-scm.com/download/win):

```powershell
irm https://raw.githubusercontent.com/jholhewres/devflow/main/install.ps1 | iex
devflow setup
```

No Windows (x86_64) rodam o fluxo, as checagens, as revisões e o gate; o ataque ainda não, e o devflow avisa
([o que o Windows tem](docs/install.md#windows), em inglês).

## Uso

| Ferramenta | O que recebe |
|---|---|
| Claude Code | plugin: tools MCP, skills `/devflow:<etapa>`, `/devflow:status`, `/devflow:pr`, subagentes revisores, o Stop hook do gate; o servidor MCP também na config de usuário, para uma sessão que carrega outro plugin chamado devflow continuar com ele ([por quê](docs/integrations.md#claude-code-and-another-plugin-named-devflow)) |
| Codex | tools MCP, o Stop hook do gate (aprovado no `/hooks` do Codex), `AGENTS.md` no projeto ([como](docs/integrations.md#codex)) |
| Gemini CLI | extensão: tools MCP, as skills das etapas e `GEMINI.md` |
| Cursor | tools MCP, o stop hook do gate, a regra do projeto ([como](docs/integrations.md#cursor)) |
| OpenCode, VS Code, Antigravity, Windsurf (Devin Desktop) | tools MCP |

Depois, peça o trabalho ao seu agente. Ele faz o brief, planeja em work
items depois do seu sim, constrói cada um com teste primeiro, roda as
checagens como evidência, manda revisar headless nas suas próprias CLIs de
revisão, ataca quando é devido e só dá como pronto quando o gate passa.

## Review Attack

Um pentest do seu código, feito por um agente. Um atacante procura uma
brecha e escreve um teste que a explora. O devflow roda esse teste num
sandbox sem rede. Ali, um achado só é confirmado se o exploit
funcionar e um teste gêmeo inofensivo, o controle, passar.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/assets/devflow-attack-narrow.svg">
    <img src="docs/assets/devflow-attack.svg" alt="o código entra; o atacante só lê e escreve hipóteses, cada uma com um teste de exploit e um controle; um sandbox sem rede roda os testes, e o atacante tem uma segunda rodada; confirmado segura o work item até a correção ser provada, e a correção é atacada de novo; não confirmado vai para o relatório, para ler ou acompanhar" width="100%">
  </picture>
</p>

Use só em código seu ou que você tem autorização para testar.

### Como ligar

```sh
devflow setup            # o fluxo inteiro, com o ataque ligado
devflow setup --attack   # só o que o ataque precisa
devflow doctor --attack  # prova o sandbox e o comando de teste; não chama modelo
```

Ele precisa de git, bubblewrap (Linux) ou docker, e uma CLI de agente em que
você já fez login (Claude Code, se você não configurar outra). O setup acha
o comando de teste para Vitest, Jest, cargo, go test, pytest, PHPUnit e
Pest. Para outro, defina `test` e `image` você mesmo.

### No fluxo de um work item

O ataque vem depois da revisão. `stages.attack.run` decide quando:

| `run` | Ataca |
|---|---|
| `sensitive` | uma mudança que é grande, que toca um caminho sensível ou que chega a uma chamada de risco (um comando, uma query, um caminho de arquivo). É o que o setup escreve num projeto novo |
| `per-item` | todo item, e depois cada mudança feita desde então |
| `release` | só quando você pede |
| `off` | nunca |

Um exploit confirmado com severidade em `review.block_on` (critical e high
por padrão) segura o item. Corrija, faça o commit e prove a correção: o
exploit tem que falhar como antes no código antigo e passar no novo. Depois
o atacante tem uma rodada para tentar furar a correção. Um ataque devido que
não rodou também segura o item. Um teste de exploit grave cujo ambiente ou
build falhou, também.

```sh
devflow attack 3                 # ataca o work item 3
devflow attack 3 --prove <run>   # prova as correções dele
```

### Sozinho

Um intervalo de commits ou um conjunto de arquivos não precisa de
`devflow.yaml`, de work item nem do gate. Onde o devflow não está ligado,
ele detecta o comando de teste e a imagem, e só escreve no projeto os dois
arquivos de resultado. Onde está, usa a sua configuração.

```sh
devflow attack --range v1.2.0..HEAD          # o que mudou entre dois commits
devflow attack --surface src/auth src/api    # arquivos e pastas como estão no HEAD
```

Só o código commitado é lido. Ou peça ao seu agente: "ataque o item 3",
"ataque o intervalo v1.2.0..HEAD", "ataque src/auth como está".

### Como configurar

No `.devflow/devflow.yaml`:

```yaml
stages:
  - uses: builtin/attack
    run: sensitive     # quando roda: a tabela acima
    # roda um teste de exploit; o setup acha
    test: go test -v -run "$DEVFLOW_EXPLOIT_TEST" "./$(dirname "$DEVFLOW_EXPLOIT")"
    image: golang:1    # a imagem docker em que ele roda
    attackers:         # até quatro, cada um com seu modelo e ponto de partida
      - { agent: claude, model: large, lens: access }
      - { agent: claude, model: default, lens: injection }
    concurrency: 2     # quantos atacantes trabalham ao mesmo tempo
security:
  targets: ["http://localhost:8080"]  # sua própria instância no ar; você confirma
```

- `lens` é por onde o atacante começa a ler: `access`, `injection`, `model`,
  `supply` ou `logic`.
- `targets` só aceita endereços locais, e só vale depois que você confirma:
  quando o cliente do seu agente pergunta, ou no terminal, com `devflow
  config set security.targets '["http://localhost:8080"]'`. O sandbox não
  tem rede, então os testes contra um alvo são rodados pela sessão do seu
  agente. Para atacar uma aplicação no ar dentro do sandbox, no ataque de um
  work item e com docker, use uma [stack
  local](docs/security.md#a-local-stack-to-attack).
- Não há chave para limite de tempo ou de tokens. Cada rodada de um atacante
  para em 40 minutos. Para gastar menos, use menos atacantes, um `model`
  menor ou `run: release`. Em novembro de 2026, antes de existir a segunda
  rodada, um atacante numa mudança de umas 700 linhas levou de 6 a 8 minutos
  e leu de 0,7 a 0,9 milhão de tokens
  ([medido](docs/measurements/2026-11-presets.md)). Hoje, espere mais.

### Relatórios e CI

Os relatórios de um item ficam em `.devflow/runs/<item>/<run>/`, em
markdown, JSON e SARIF, com rascunhos de issue. Os de um intervalo ou de
arquivos ficam no cache do devflow, fora do repositório; o comando mostra
onde. `devflow status --attack` resume os ataques de um projeto com o
devflow ligado.

`--range` e `--surface` também escrevem `devflow-attack.sarif` e
`devflow-attack.junit.xml` na pasta atual. Saem com 1 se há um exploit
confirmado em `block_on`, ou um dessa gravidade cujo ambiente ou build
falhou, e com 2 se o próprio ataque não conseguiu rodar. Sem um sandbox ou
comando de teste que funcione, esses comandos não rodam os exploits: cada um é
um aviso, e se houver um em `block_on` eles saem com 2.
[Exemplos para GitHub Actions e Jenkins](docs/security.md#in-ci).

### O que ele nunca faz, e os limites

- Não ataca hosts de terceiros, não publica o que achou e não contorna a
  recusa de um modelo.
- Num repositório público, tome cuidado: o arquivo do work item lista o que o
  ataque achou, e o log do CI mostra onde está cada brecha grave confirmada.
- Não acha tudo. Nenhum achado não quer dizer nenhuma brecha.
- O atacante é um modelo que você escolhe: o código que ele lê vai para o
  provedor desse modelo.
- Sem um sandbox que funcione, a sessão do seu agente roda os testes de
  exploit, com as suas permissões, e o devflow não confere o controle deles.

Detalhes: [docs/security.md](docs/security.md). O que o sandbox garante:
[SECURITY.md](SECURITY.md). Os dois em inglês.

## Documentação

A documentação detalhada está em inglês.

| | |
|---|---|
| [Configuração](docs/configuration.md) | comandos, `devflow.yaml`, critérios de aceite, modelos, chaves |
| [Segurança e ataque](docs/security.md) | o revisor de segurança, a etapa de ataque, o sandbox, tempo e tokens, relatórios e CI |
| [Integrações](docs/integrations.md) | o que cada CLI de agente e IDE recebe, e como |
| [Instalação e atualização](docs/install.md) | as opções do instalador, a atualização automática, as releases assinadas |
| [Design e releases](docs/plan.md) | como o devflow é feito, e o que cada release mudou |
| [SECURITY.md](SECURITY.md) | o que o devflow toca, e o que o sandbox garante |
| [Contribuir](CONTRIBUTING.md) | como compilar, testar e enviar uma mudança |

## Licença

[Apache-2.0](LICENSE). Veja o [NOTICE](NOTICE).

---

<p align="center">O devflow é feito pelo <a href="https://devpit.app">devpit.app</a>.</p>
