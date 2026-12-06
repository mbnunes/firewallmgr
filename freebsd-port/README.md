# FreeBSD Port Skeleton (`security/firewallmgr`)

Esta pasta contém o esqueleto oficial do port para submissão ao **FreeBSD Ports Collection** (`security/firewallmgr`).

## Estrutura

```text
freebsd-port/security/firewallmgr/
├── Makefile       # Definição do port (USES=python, gnome, gettext, shebangfix, autoplist)
├── pkg-descr      # Descrição do pacote (<= 80 colunas)
├── pkg-message    # Mensagem pós-instalação em formato UCL
└── distinfo       # Gerado via `make makesum` após publicar a tag v1.0 no GitHub
```

## Passo a Passo para Oficializar no FreeBSD Ports

### 1. Publicar a release/tag no GitHub
O `Makefile` usa `USE_GITHUB= yes`, `GH_ACCOUNT= mbnunes`, `DISTVERSIONPREFIX= v` e `DISTVERSION= 1.0`. Antes de gerar o `distinfo`, crie e envie a tag `v1.0`:

```shell
git tag -a v1.0 -m "Release FirewallMgr 1.0"
git push origin v1.0
```

### 2. Copiar o port para a árvore do FreeBSD Ports
Clone a árvore oficial do FreeBSD Ports (ou use `/usr/ports`):

```shell
git clone --depth 1 https://git.freebsd.org/ports.git ~/freebsd-ports
cp -R freebsd-port/security/firewallmgr ~/freebsd-ports/security/firewallmgr
```

Registre `SUBDIR += firewallmgr` em ordem alfabética dentro de `~/freebsd-ports/security/Makefile`.

### 3. Gerar `distinfo` e validar com `portlint`

```shell
cd ~/freebsd-ports/security/firewallmgr
make makesum
portlint -AC
```

### 4. Testar build, stage e plist (obrigatório antes da submissão)

```shell
make stage
make check-plist
make stage-qa
```

### 5. Testar em jail limpo com Poudriere (recomendado pelos committers)

```shell
sudo poudriere testport -j <nome-da-jail> -p <nome-da-arvore> security/firewallmgr
```

### 6. Submeter o port ao FreeBSD
1. Gere o patch a partir do seu clone do `ports`:
   ```shell
   cd ~/freebsd-ports
   git add security/Makefile security/firewallmgr
   git commit -m "security/firewallmgr: Add new port"
   git format-patch -1 HEAD
   ```
2. Abra um ticket em **https://bugs.freebsd.org/bugzilla/** em:
   * **Product:** `Ports & Packages`
   * **Component:** `Individual Port(s)`
   * **Summary:** `[NEW PORT] security/firewallmgr: Graphical GTK3 firewall manager for IPFW, PF, and IPFILTER`
3. Anexe o arquivo `.patch` gerado e informe os resultados do `portlint -AC` e do `poudriere testport`.
