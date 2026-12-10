use super::*;

#[test]
#[ignore = "requires the disposable catalog workspace from tests/authoring.sh --lsp"]
fn catalog_authoring_uses_the_selected_settings_contract() {
    let root = std::path::PathBuf::from(std::env::var_os("SRX_AUTHORING_PROJECT").unwrap());
    let binary = std::env::var_os("SRX_AUTHORING_BINARY").unwrap();
    let path = root.join("main.srx");
    let text = std::fs::read_to_string(&path).unwrap();
    let document = uri(&path);
    let at = |needle: &str| {
        let offset = text.find(needle).unwrap() + 2;
        json!({"textDocument":{"uri":document},"position":position(&text, offset)})
    };
    let mut client = Client::with_binary(&binary, &root, "utf-16", false, "bundled", false);
    client.open(&document, &text);
    assert_eq!(
        client.diagnostics(&document, 1)["params"]["diagnostics"],
        json!([])
    );

    let hover = client.request("textDocument/hover", at("nginx_settings"));
    assert!(
        hover["result"]["contents"]["value"]
            .as_str()
            .unwrap()
            .contains("PackageRef"),
        "{hover}"
    );
    let definition = client.request("textDocument/definition", at("nginx_settings"));
    let target = Url::parse(definition["result"]["uri"].as_str().unwrap())
        .unwrap()
        .to_file_path()
        .unwrap()
        .canonicalize()
        .unwrap();
    assert_eq!(
        target,
        root.join("../srx-pkgs/recipes/packages/nginx/integration.srx")
            .canonicalize()
            .unwrap()
    );
    let completion = client.request("textDocument/completion", at("listen ="));
    assert!(
        completion["result"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["label"] == "listen"
                    && item["detail"]
                        .as_str()
                        .unwrap()
                        .contains("ListenPort")
            }),
        "{completion}"
    );

    let broken = text.replace("proxyPass =", "proxyPas =");
    let start = broken.find("proxyPas").unwrap();
    client.notify(
        "textDocument/didChange",
        json!({"textDocument":{"uri":document,"version":2},"contentChanges":[{"text":broken}]}),
    );
    let report = client.wait(|message| {
        message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["version"] == 2
            && message["params"]["uri"] == document
            && message["params"]["diagnostics"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
    });
    assert!(
        report["params"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["code"] == "srx.type-check"
                    && item["range"]["start"] == position(&broken, start)
                    && item["range"]["end"] == position(&broken, start + "proxyPas".len())
                    && item["message"]
                        .as_str()
                        .unwrap()
                        .contains("`proxyPass`")
            }),
        "{report}"
    );

    let unformatted = text.replace("    pkgs = \"path:", " pkgs = \"path:");
    client.notify(
        "textDocument/didChange",
        json!({"textDocument":{"uri":document,"version":3},"contentChanges":[{"text":unformatted}]}),
    );
    assert_eq!(
        client.diagnostics(&document, 3)["params"]["diagnostics"],
        json!([])
    );
    let response = client.request(
        "textDocument/formatting",
        json!({"textDocument":{"uri":document},"options":{"tabSize":4,"insertSpaces":true}}),
    );
    assert_eq!(response["result"][0]["newText"], text);
    client.stop();
}
