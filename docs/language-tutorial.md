# Write your first srx project

You will create a project, import a module, validate TOML with an srx type,
plan a local recipe, and select packages and a service from the catalog.
Start with [`srx` on your `PATH`](install.md) and a checkout of this repository.
The steps only check and plan: they do not download package sources, build
packages, or require a running systemd manager.

## 1. Create a project

Run these commands from the repository root, in the same shell:

<!-- example: create-project -->

```sh
examples="$PWD/examples/authoring"
workspace=$(mktemp -d)
mkdir "$workspace/local"
cd "$workspace/local"
cat > main.srx <<'SRX'
outputs {
    message: ConfigText = "Hello from srx";
}
SRX
srx fmt --check main.srx
srx project check .
```

`main.srx` is the entry point. `outputs` declares what the project exposes;
`ConfigText` is the bundled standard library's type for configuration text.
`srx fmt FILE` prints the canonical source to stdout; `--check` instead fails
if the file differs. Neither form edits the file. With an srx built from this checkout (newer than the
`v0.1.0` release), pass `--write FILE` if you
want to replace a regular, singly linked working file with the formatted text.
If the formatter cannot preserve permissions, `user.*` extended attributes,
or the POSIX access ACL, it leaves the file untouched. Replacement needs a Linux
file lease. If another process holds the file open or the filesystem does not
support leases, the command reports the error before replacing it. If another editor saves
during replacement, check the reported conflict and recovery path before retrying.

## 2. Split the settings into a module

<!-- example: copy-settings -->

```sh
mkdir config assets recipes
cp "$examples/local/config/settings.srx" config/
cp "$examples/local/assets/settings.toml" assets/
```

Open [`config/settings.srx`](../examples/authoring/local/config/settings.srx).
`value Port(int) where 1 ..= 65535` defines a nominal integer type with a
range. `Settings` defaults the port to `8080`, but its name is required:
`#[key("display-name")]` maps the srx field `name` to the external key
`display-name`. `pub` lets another module refer to the type.

Declare `config = "modules:config";` in `main.srx` to map
`config/settings.srx` to `config::settings`. Replace the first `main.srx` with:

<!-- example: split-module -->

```srx
inputs {
    config = "modules:config";
}
fn settings_yaml() -> ConfigText {
    let settings = std::toml::decode<config::settings::Settings>(std::files::read_text("assets/settings.toml"));
    std::yaml::encode<config::settings::Settings>(settings)
}
outputs {
    message: ConfigText = settings_yaml();
}
```

Run the check again:

<!-- example: check-module -->

```sh
srx project check .
```

`decode` validates the input against `Settings` before it is rendered as YAML.
Try adding `port = 65536` to `assets/settings.toml`, then run the check again.
Restore the file before continuing:
`cp "$examples/local/assets/settings.toml" assets/`.

## 3. Export a local recipe and a Services output

<!-- example: plan-local-recipe -->

```sh
cp "$examples/local/recipes/greeting.srx" recipes/
cp "$examples/local/assets/message.txt" assets/
cp "$examples/local/main.srx" .
srx project check .
srx project lock .
srx build .#greeting --dry-run
srx project plan . --output os
```

Read [`recipes/greeting.srx`](../examples/authoring/local/recipes/greeting.srx)
alongside [`main.srx`](../examples/authoring/local/main.srx). The recipe declares
a local source by path, SHA-256 and size limit. Its build copies that raw file
to `message.txt` in the `out` output. If you intentionally change the asset,
recompute its SHA-256 with `sha256sum assets/message.txt` and update the recipe.
`pub let greeting = recipe_ref(recipes::greeting::make);` exports a lazy recipe
reference; `.#greeting` selects it without changing what the `os` output uses.

`os` is a `Services` output with a configuration-only `Service`. The plan
shows `settings.yaml`, including `display-name` and the default `port: 8080`.
The name is relative to that service, not a destination on the host. This
service has no command or process to start. `project lock` records the inputs
and assets that the plan uses; rerun it after intentional source edits.

## 4. Select catalog packages and use a platform condition

The catalog is another srx project. Check it out next to the example projects,
so the `path:../srx-pkgs` input in each `main.srx` resolves:

<!-- example: plan-catalog -->

```sh
cd "$workspace"
git clone https://github.com/ryro-hq/srx-pkgs.git
cp -R "$examples/hello-shell" "$examples/nginx-service" .
srx project lock srx-pkgs

srx project check hello-shell
srx project lock hello-shell
srx project plan hello-shell --output dev

srx project check nginx-service
srx project lock nginx-service
srx project plan nginx-service --output os
```

[`hello-shell`](../examples/authoring/hello-shell/main.srx) selects GNU Hello
2.12.1 for Linux x86-64 musl and exposes only its `hello` command in the `dev`
shell. `pkgs.forPlatform` selects the **package target**, not the architecture
detected on the machine running the CLI.

[`nginx-service`](../examples/authoring/nginx-service/main.srx) selects nginx
1.30.6 `minimal`; its package reference determines the types of `listen` and
`proxyPass`. The plan lists a rendered `nginx.conf`, a configuration validator,
and a server process. The package selection is inside the `if` branch:
if you change `system` in `forPlatform` to `linux-aarch64` and relock, the plan
contains no packages or services. The alternate branch must still parse and
resolve names. Neither the empty plan nor the ability to spell an ARM64 target
means the catalog ships ARM64 nginx.

To actually build Hello or run nginx on a supported host, follow
[First ten minutes](first-ten-minutes.md). The typed nginx example here is a
planning example, not the runnable nginx configuration from that walkthrough.
Continue with the [cookbook](language-cookbook.md) or look up syntax in the
[language reference](language.md).
