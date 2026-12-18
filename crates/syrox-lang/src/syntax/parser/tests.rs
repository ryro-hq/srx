use super::*;

#[test]
fn signed_decimal_literals_include_i64_minimum_and_reject_overflow_or_separated_signs() {
    let source = Source::new(
        "signed.srx",
        "value I(int) where -9223372036854775808..=9223372036854775807; fn f(x: I) -> I { match x { -17 => -0, _ => -9223372036854775808 } }",
    )
    .unwrap();
    analyze(&source).unwrap();
    for literal in [
        "-9223372036854775809",
        "9223372036854775808",
    ] {
        let source = Source::new("overflow.srx", format!("let bad = {literal};")).unwrap();
        assert!(analyze(&source).unwrap_err().iter().any(|error| {
            error.message == "integer literal exceeds i64"
                && source.text()[error.span.range()] == *literal
        }));
    }
    for literal in ["- 17", "--17", "+17"] {
        let source = Source::new("invalid.srx", format!("let bad = {literal};")).unwrap();
        assert!(analyze(&source).is_err());
    }
}

#[test]
fn representative_source_builds_a_complete_ast() {
    let source = Source::new(
        "main.srx",
        r#"
                use std::pkg::{Package, Arch,};
                inputs { channel = "stable"; }
                type Name = std::Name;
                opaque struct Request<owner O, T> in [machine, user,] {
                    name: Name = "pkg-${channel.name}";
                    packages: [Package] = [];
                }
                enum Mode { Fast, Safe, }
                value Port(int) where 1..=65535, validate(self);
                resource User(str) in machine where in ["root", "build",];
                fn make(name: Name, packages: [Package],) -> Request<Name> {
                    let all = packages ++ [std::base()];
                    Request<Name> { name = name; packages = all; }
                }
                outputs {
                    request: Request<Name> = erase<Request<Name>>(make("app", []));
                    type PublicRequest = Request<Name>;
                    build: fn(Name, [Package],) -> Request<Name> = tools::build;
                }
            "#,
    )
    .unwrap();
    let program = analyze(&source).unwrap();
    assert_eq!(program.declaration_count(), 9);
    assert!(matches!(
        program.items[3].kind,
        ItemKind::Struct(_)
    ));
    assert!(matches!(
        program.items[8].kind,
        ItemKind::Outputs(_)
    ));
}

#[test]
fn qualified_module_path_is_preserved() {
    let source = Source::new("main.srx", "mod a::b::c { type T = root::T; }").unwrap();
    let program = analyze(&source).unwrap();
    let ItemKind::Module(module) = &program.items[0].kind else {
        panic!("expected module");
    };
    let names: Vec<_> = module
        .path
        .segments
        .iter()
        .map(|name| name.text.as_str())
        .collect();
    assert_eq!(names, ["a", "b", "c"]);
    assert_eq!(module.items.len(), 1);
}

#[test]
fn sources_keep_repeated_qualified_modules_and_delimiters_independent() {
    let mut sources = SourceSet::new();
    let first = sources
        .add(
            "first.srx",
            "mod shared::qualified { type First = Root; }",
        )
        .unwrap();
    let second = sources
        .add(
            "second.srx",
            "mod shared::qualified { type Second = Root; }",
        )
        .unwrap();
    let parsed = parse_sources(&sources).unwrap();

    for source_id in [first, second] {
        let program = parsed.get(source_id).unwrap();
        let ItemKind::Module(module) = &program.items[0].kind else {
            panic!("expected module");
        };
        assert_eq!(program.items[0].span.source_id(), source_id);
        assert_eq!(module.path.span.source_id(), source_id);
        assert_eq!(
            module
                .path
                .segments
                .iter()
                .map(|segment| segment.text.as_str())
                .collect::<Vec<_>>(),
            ["shared", "qualified"]
        );
    }

    let mut split = SourceSet::new();
    let unclosed = split
        .add(
            "unclosed.srx",
            "mod shared::qualified { type First = Root;",
        )
        .unwrap();
    let stray_close = split
        .add(
            "stray-close.srx",
            "} mod shared::qualified { type Second = Root; }",
        )
        .unwrap();
    let errors = parse_sources(&split).unwrap_err();

    assert!(errors.iter().any(|error| {
        error.span.source_id() == unclosed && error.message.contains("expected `}`")
    }));
    assert!(errors.iter().any(|error| {
        error.span.source_id() == stray_close && error.message.contains("expected a declaration")
    }));
    assert!(
        errors
            .windows(2)
            .all(|pair| pair[0].span.source_id() <= pair[1].span.source_id())
    );
}

#[test]
fn parse_sources_caps_diagnostics_across_files_in_source_order() {
    let mut sources = SourceSet::new();
    let first = sources
        .add("first.srx", "? ".repeat(200))
        .unwrap();
    let second = sources
        .add("second.srx", "? ".repeat(200))
        .unwrap();
    sources
        .add("third.srx", "? ".repeat(200))
        .unwrap();

    let errors = parse_sources(&sources).unwrap_err();
    assert_eq!(errors.len(), MAX_DIAGNOSTICS);
    assert_eq!(
        errors
            .iter()
            .filter(|error| error.span.source_id() == first)
            .count(),
        200
    );
    assert_eq!(
        errors
            .iter()
            .filter(|error| error.span.source_id() == second)
            .count(),
        56
    );
    assert!(errors.windows(2).all(|pair| {
        (pair[0].span.source_id(), pair[0].span.start())
            <= (pair[1].span.source_id(), pair[1].span.start())
    }));
}

#[test]
fn invalid_field_syntax_is_rejected_without_a_partial_program() {
    let source = Source::new("broken.srx", "struct Broken { field [int]; }").unwrap();
    let errors = analyze(&source).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.message.contains("`:`"))
    );
    assert!(
        errors[0]
            .render(&source)
            .contains("broken.srx:1:")
    );
}

#[test]
fn invalid_function_internal_syntax_is_rejected() {
    let source = Source::new("broken.srx", "fn bad() { let x = 1 x }").unwrap();
    let errors = analyze(&source).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.message.contains("`;`"))
    );
}

#[test]
fn nesting_beyond_limit_is_rejected() {
    let mut text = "fn deep() { ".to_owned();
    text.push_str(&"(".repeat(MAX_DEPTH));
    text.push('1');
    text.push_str(&")".repeat(MAX_DEPTH));
    text.push_str(" }");
    let source = Source::new("deep.srx", text).unwrap();
    let errors = analyze(&source).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.message.contains("nesting"))
    );
}

#[test]
fn nested_matches_are_covered_by_the_nesting_limit() {
    let mut expression = "x".to_owned();
    for _ in 0..MAX_DEPTH {
        expression = format!("match {expression} {{ _ => x }}");
    }
    let source = Source::new(
        "deep-match.srx",
        format!("fn deep() {{ {expression} }}"),
    )
    .unwrap();
    let errors = analyze(&source).unwrap_err();

    assert!(
        errors
            .iter()
            .any(|error| error.message.contains("nesting"))
    );
}

#[test]
fn long_concat_and_field_chains_are_flat() {
    const CHAIN_LENGTH: usize = 10_000;

    let mut text = "fn chains() { ".to_owned();
    text.push_str(&"x ++ ".repeat(CHAIN_LENGTH));
    text.push_str("x; x");
    text.push_str(&".field".repeat(CHAIN_LENGTH));
    text.push_str(" }");
    let source = Source::new("chains.srx", text).unwrap();
    let program = analyze(&source).unwrap();
    let ItemKind::Function(function) = &program.items[0].kind else {
        panic!("expected function");
    };
    let StatementKind::Expression(concat) = &function.body.statements[0].kind else {
        panic!("expected expression statement");
    };
    let ExpressionKind::Concat(expressions) = &concat.kind else {
        panic!("expected concat expression");
    };
    let ExpressionKind::Field {
        fields,
        ..
    } = &function.body.tail.as_ref().unwrap().kind
    else {
        panic!("expected field expression");
    };

    assert_eq!(expressions.len(), CHAIN_LENGTH + 1);
    assert_eq!(fields.len(), CHAIN_LENGTH);
}

#[test]
fn postfix_calls_and_fields_have_a_bounded_expression_depth() {
    let text = format!(
        "fn nested() {{ f{} }}",
        "().field".repeat(MAX_DEPTH)
    );
    let source = Source::new("nested.srx", text).unwrap();
    assert!(
        analyze(&source)
            .unwrap_err()
            .iter()
            .any(|diagnostic| {
                diagnostic
                    .message
                    .contains("chain exceeds syntax nesting limit")
            })
    );
}

#[test]
fn invalid_empty_and_string_forms_are_rejected() {
    let cases = [
        ("empty generic", "type T = Generic<>;"),
        ("empty struct generic", "fn f() { Generic<> {} }"),
        ("empty refinement", "value V(int) where in [];"),
        (
            "raw carriage return",
            "inputs { value = \"a\rb\"; }",
        ),
        (
            "keyword interpolation",
            "inputs { value = \"${match}\"; }",
        ),
    ];

    for (name, text) in cases {
        let source = Source::new(format!("{name}.srx"), text).unwrap();
        assert!(analyze(&source).is_err(), "{name} was accepted");
    }
}

#[test]
fn failed_item_restores_depth_and_recovery_preserves_consumed_syntax() {
    let source = Source::new("recovery.srx", "inputs { broken } type Good = T;").unwrap();
    let tokens: Vec<_> = lex(SourceId::SINGLE, &source)
        .tokens
        .into_iter()
        .filter(|token| !token.kind.is_trivia())
        .collect();
    let mut parser = Parser::new(SourceId::SINGLE, &source, &tokens);

    assert!(parser.parse_item().is_none());
    assert_eq!(parser.depth, 0);
    assert!(parser.at > 0);

    parser.recover_item(0, false);
    let item = parser
        .parse_item()
        .expect("recovery should reach the type alias");
    assert!(matches!(item.kind, ItemKind::TypeAlias(_)));
    assert_eq!(parser.depth, 0);
}

#[test]
fn descriptions_attach_to_declarations_and_fields_as_metadata() {
    let source = Source::new(
        "described.srx",
        r#"#[description("Selects an exact release.")]
pub fn make() -> Settings { Settings {} }
#[description("Port settings.")] struct Settings {
    #[description("TCP port.")] #[key("listen-port")] listen: Port;
    #[key("other-port")]
    #[description("Fallback port.")]
    other: Port;
    plain: Port;
}
#[description("A TCP port.")] pub value Port(int);
impl Settings { #[description("Reads the port.")] fn port(settings: Self) -> Port { settings.listen } }
fn undescribed() -> Port { 1 }
"#,
    )
    .unwrap();
    let program = analyze(&source).unwrap();
    let text = |span: Span| &source.text()[span.range()];

    let make = &program.items[0];
    let description = make.description.as_ref().unwrap();
    assert_eq!(description.text, "Selects an exact release.");
    assert_eq!(
        text(description.span),
        r#"#[description("Selects an exact release.")]"#
    );
    // The declaration span still starts at the declaration, not the attribute.
    assert!(text(make.span).starts_with("pub fn make"));

    let ItemKind::Struct(settings) = &program.items[1].kind else {
        panic!("expected struct");
    };
    assert_eq!(
        program.items[1]
            .description
            .as_ref()
            .unwrap()
            .text,
        "Port settings."
    );
    let fields: Vec<_> = settings
        .fields
        .iter()
        .map(|field| {
            (
                field.name.text.as_str(),
                field.key.as_deref(),
                field
                    .description
                    .as_ref()
                    .map(|d| d.text.as_str()),
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("listen", Some("listen-port"), Some("TCP port.")),
            (
                "other",
                Some("other-port"),
                Some("Fallback port.")
            ),
            ("plain", None, None),
        ]
    );
    assert_eq!(
        program.items[2]
            .description
            .as_ref()
            .unwrap()
            .text,
        "A TCP port."
    );
    let ItemKind::Module(methods) = &program.items[3].kind else {
        panic!("expected methods");
    };
    let described: Vec<_> = methods
        .items
        .iter()
        .filter_map(|item| item.description.as_ref())
        .map(|description| description.text.as_str())
        .collect();
    assert_eq!(described, ["Reads the port."]);
    assert!(program.items[4].description.is_none());
}

#[test]
fn description_length_is_counted_in_characters_up_to_the_limit() {
    for (character, count, accepted) in [
        ('a', 80, true),
        ('é', 80, true),
        ('a', 81, false),
        ('é', 81, false),
    ] {
        let description: String = std::iter::repeat_n(character, count).collect();
        let source = Source::new(
            "length.srx",
            format!("#[description(\"{description}\")] value I(int);"),
        )
        .unwrap();
        match analyze(&source) {
            Ok(program) => {
                assert!(accepted, "{count} `{character}` must be rejected");
                assert_eq!(
                    program.items[0]
                        .description
                        .as_ref()
                        .unwrap()
                        .text,
                    description
                );
            }
            Err(errors) => {
                assert!(
                    !accepted,
                    "{count} `{character}` must be accepted"
                );
                assert_eq!(errors.len(), 1);
                assert_eq!(
                    errors[0].message,
                    "description exceeds 80 characters"
                );
                assert_eq!(
                    errors[0].note.as_deref(),
                    Some("this description has 81 characters")
                );
            }
        }
    }
}

#[test]
fn invalid_descriptions_and_attributes_report_one_precise_error() {
    for (text, message) in [
        (
            r#"#[description("for ${name}")] value I(int);"#,
            "description must be a literal string",
        ),
        (
            r#"#[description("")] value I(int);"#,
            "description must not be empty",
        ),
        (
            r#"#[description("   ")] value I(int);"#,
            "description must not be empty",
        ),
        (
            r#"#[description(" padded")] value I(int);"#,
            "description must not start or end with whitespace",
        ),
        (
            r#"#[description("two\nlines")] value I(int);"#,
            "description must be a single line",
        ),
        (
            r#"#[description("tab\tstop")] value I(int);"#,
            "description must be a single line",
        ),
        (
            "#[description(\"\"\"block\"\"\")] value I(int);",
            "description must be a single line",
        ),
        (
            r#"#[description("one")] #[description("two")] value I(int);"#,
            "duplicate `description` attribute",
        ),
        (
            r#"struct S { #[description("one")] #[description("two")] x: I; }"#,
            "duplicate `description` attribute",
        ),
        (
            r#"struct S { #[key("a")] #[key("b")] x: I; }"#,
            "duplicate `key` attribute",
        ),
        (
            r#"#[description("Imports.")] use a::b;"#,
            "this declaration does not accept a description",
        ),
        (
            r#"#[description("A module.")] mod m {}"#,
            "this declaration does not accept a description",
        ),
        (
            r#"#[description("Results.")] outputs {}"#,
            "this declaration does not accept a description",
        ),
        (
            r#"#[doc("Long text.")] value I(int);"#,
            "unknown attribute",
        ),
        (
            r#"#[key("name")] value I(int);"#,
            "unknown attribute",
        ),
        (
            r#"struct S { #[doc("Long text.")] x: I; }"#,
            "unknown field attribute",
        ),
    ] {
        let source = Source::new("invalid.srx", text).unwrap();
        let errors = analyze(&source).unwrap_err();
        let messages: Vec<_> = errors
            .iter()
            .map(|error| error.message.as_str())
            .collect();
        assert_eq!(messages, [message], "{text}");
    }
}
