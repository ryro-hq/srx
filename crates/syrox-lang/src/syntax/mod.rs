//! Syntax for `.srx` files, with spans into the original text.
//!
//! [`parse_sources`] accepts a source set for the language pipeline and reports
//! syntax errors before resolution. [`parse_file`] also retains tokens, comments
//! and incomplete regions for editor queries. A recovered tree lets a query
//! continue; it does not make the file valid.
//!
//! See [`parser`] for recovery and resource limits, then [`crate::resolver`] for
//! binding names in a successfully parsed source set.

pub mod lexer;
pub mod parser;

pub use parser::{
    FunctionSignature, ParsedFile, SyntaxElement, SyntaxKeyword, SyntaxKind, SyntaxNode,
    SyntaxToken, SyntaxTokenKind, SyntaxTree, analyze, parse_file, parse_sources,
};

use std::collections::BTreeMap;

use crate::{source::SourceDomainId, source::SourceId, source::Span};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSources {
    pub(crate) sources: Vec<ParsedSource>,
    pub(crate) input_domains: BTreeMap<SourceDomainId, BTreeMap<String, SourceDomainId>>,
    pub(crate) project_roots: std::collections::BTreeSet<SourceDomainId>,
}

impl ParsedSources {
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &ParsedSource> {
        self.sources.iter()
    }

    pub fn get(&self, source_id: SourceId) -> Option<&ParsedProgram> {
        self.sources
            .get(source_id.index())
            .filter(|source| source.source_id == source_id)
            .map(|source| &source.program)
    }

    /// Project root that owns a source, including sources in its local modules.
    pub fn owner(&self, source_id: SourceId) -> Option<SourceDomainId> {
        let domain = self.sources.get(source_id.index())?.domain;
        if domain == SourceDomainId::project() || self.project_roots.contains(&domain) {
            return Some(domain);
        }
        self.input_domains
            .iter()
            .find_map(|(parent, aliases)| {
                aliases
                    .values()
                    .any(|candidate| *candidate == domain)
                    .then_some(*parent)
            })
    }

    pub fn declaration_count(&self) -> usize {
        self.sources
            .iter()
            .map(|source| source.program.declaration_count())
            .sum()
    }

    pub(crate) fn input_domain(
        &self,
        parent: SourceDomainId,
        alias: &str,
    ) -> Option<SourceDomainId> {
        self.input_domains
            .get(&parent)?
            .get(alias)
            .copied()
    }

    pub(crate) fn is_input_domain(&self, domain: SourceDomainId) -> bool {
        self.input_domains.values().any(|aliases| {
            aliases
                .values()
                .any(|candidate| *candidate == domain)
        })
    }

    pub(crate) fn is_project_root(&self, domain: SourceDomainId) -> bool {
        domain == SourceDomainId::project() || self.project_roots.contains(&domain)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSource {
    pub(crate) source_id: SourceId,
    pub(crate) domain: SourceDomainId,
    pub(crate) module: Vec<String>,
    pub(crate) program: ParsedProgram,
}

impl ParsedSource {
    pub const fn source_id(&self) -> SourceId {
        self.source_id
    }

    pub const fn domain(&self) -> SourceDomainId {
        self.domain
    }

    pub const fn program(&self) -> &ParsedProgram {
        &self.program
    }

    pub fn module(&self) -> &[String] {
        &self.module
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedProgram {
    pub items: Vec<Item>,
}

impl ParsedProgram {
    pub fn declaration_count(&self) -> usize {
        self.items.len()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ident {
    pub text: String,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub segments: Vec<Ident>,
    pub span: Span,
}

impl Path {
    pub(crate) fn display(&self) -> String {
        self.segments
            .iter()
            .map(|segment| segment.text.as_str())
            .collect::<Vec<_>>()
            .join("::")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub kind: ItemKind,
    pub public: bool,
    /// Authoring metadata from `#[description("...")]`; never evaluated.
    pub description: Option<Description>,
    /// The declaration itself, starting after any attributes.
    pub span: Span,
}

/// One line of plain text that describes a declaration or a struct field.
///
/// Editors and catalog tooling display it. It is not part of any evaluated
/// value, so it cannot change a recipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    /// Decoded text: one non-empty line of at most
    /// [`MAX_DESCRIPTION_CHARACTERS`] characters.
    pub text: String,
    /// The complete attribute, from `#` to `]`.
    pub span: Span,
}

/// Longest accepted description, counted in Unicode scalar values.
pub const MAX_DESCRIPTION_CHARACTERS: usize = 80;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemKind {
    Module(Module),
    Use(Use),
    Inputs(Inputs),
    Outputs(Outputs),
    Publication(Publication),
    TypeAlias(TypeAlias),
    Struct(Struct),
    Enum(Enum),
    Resource(PrimitiveDeclaration),
    Value(PrimitiveDeclaration),
    Function(Function),
    Binding(GlobalBinding),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalBinding {
    pub name: Ident,
    pub ty: Option<Type>,
    pub value: Expression,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    pub contract: Option<ModuleContract>,
    pub path: Path,
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleContract {
    Methods {
        target: Type,
    },
    Trait {
        associated: Vec<Ident>,
        parents: Vec<Path>,
    },
    Implementation {
        trait_path: Path,
        target: Type,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Use {
    pub path: Path,
    pub names: Option<Vec<Ident>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inputs {
    pub entries: Vec<Input>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub name: Ident,
    pub value: StringLiteral,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outputs {
    pub entries: Vec<Output>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub kind: OutputKind,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publication {
    pub result: Type,
    pub namespace: Path,
    pub export: Ident,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputKind {
    Value {
        name: Ident,
        ty: Type,
        value: Expression,
    },
    Type {
        name: Ident,
        ty: Type,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeAlias {
    pub name: Ident,
    pub type_parameters: Vec<TypeParameter>,
    pub ty: Type,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Struct {
    pub name: Ident,
    pub opaque: bool,
    pub type_parameters: Vec<TypeParameter>,
    pub scopes: Vec<Ident>,
    pub fields: Vec<Field>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeParameter {
    pub bounds: Vec<Path>,
    pub name: Ident,
    pub owner: bool,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub key: Option<String>,
    pub description: Option<Description>,
    pub name: Ident,
    pub ty: Type,
    pub default: Option<Expression>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enum {
    pub name: Ident,
    pub type_parameters: Vec<TypeParameter>,
    pub variants: Vec<EnumVariant>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumVariant {
    pub name: Ident,
    pub payload: Vec<Type>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Primitive {
    Int,
    Str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrimitiveDeclaration {
    pub name: Ident,
    pub primitive: Primitive,
    pub scope: Option<Ident>,
    pub refinements: Vec<Refinement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refinement {
    pub kind: RefinementKind,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefinementKind {
    Range {
        start: IntegerLiteral,
        end: IntegerLiteral,
        inclusive: bool,
    },
    Set(Vec<Literal>),
    Predicate(Path),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub abstract_member: bool,
    pub name: Ident,
    pub type_parameters: Vec<TypeParameter>,
    pub parameters: Vec<Parameter>,
    pub result: Option<Type>,
    pub body: Block,
}

impl Function {
    pub fn has_bounds(&self) -> bool {
        self.type_parameters
            .iter()
            .any(|parameter| !parameter.bounds.is_empty())
    }
    pub fn is_static(&self) -> bool {
        self.parameters
            .iter()
            .any(|parameter| parameter.constant)
    }
    pub fn inferred_result(&self) -> bool {
        self.result.as_ref().is_some_and(|ty| matches!(&ty.kind, TypeKind::Named { path, arguments } if arguments.is_empty() && path.segments.len() == 1 && path.segments[0].text == "_"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameter {
    /// The checker requires a known value and specializes the body at the call.
    pub constant: bool,
    pub name: Ident,
    pub ty: Type,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub statements: Vec<Statement>,
    pub tail: Option<Box<Expression>>,
    pub span: Span,
    /// Contains recovery nodes or a missing closing delimiter; never executable.
    pub incomplete: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub kind: StatementKind,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatementKind {
    /// An unknown statement fragment, retained only by recoverable analysis.
    Recovery {
        binding: Option<RecoveredBinding>,
    },
    Let {
        name: Ident,
        ty: Option<Type>,
        value: Expression,
    },
    Expression(Expression),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredBinding {
    pub name: Ident,
    pub ty: Option<Type>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Type {
    pub kind: TypeKind,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeKind {
    Named {
        path: Path,
        arguments: Vec<Type>,
    },
    List(Box<Type>),
    Function {
        parameters: Vec<Type>,
        result: Box<Type>,
        once: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expression {
    pub kind: ExpressionKind,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpressionKind {
    MethodCall {
        receiver: Box<Expression>,
        method: Ident,
        arguments: Vec<Expression>,
    },
    If {
        condition: Box<Expression>,
        branches: [Box<Expression>; 2],
    },
    Equality {
        left: Box<Expression>,
        right: Box<Expression>,
        negated: bool,
    },
    Let(Block),
    Memoize(Box<Expression>),
    /// Reorder items by a parallel list of reusable primitive keys. Items are
    /// moved, so sorting also supports affine elements without copying them.
    SortByKeys {
        items: Box<Expression>,
        keys: Box<Expression>,
    },
    ModuleExports {
        namespace: Path,
        export: Ident,
        mapper: Box<Expression>,
    },
    Compare {
        left: Box<Expression>,
        right: Box<Expression>,
        branches: [Box<Expression>; 3],
    },
    Integer(IntegerLiteral),
    String(StringLiteral),
    Path(Path),
    Specialize {
        function: Path,
        arguments: Vec<Type>,
    },
    Fold {
        items: Box<Expression>,
        initial: Box<Expression>,
        step: Box<Expression>,
    },
    Call {
        callee: Path,
        arguments: Vec<Expression>,
    },
    Apply {
        callee: Box<Expression>,
        arguments: Vec<Expression>,
    },
    Closure {
        parameters: Vec<Parameter>,
        result: Type,
        body: Block,
        once: bool,
    },
    Struct {
        path: Path,
        type_arguments: Vec<Type>,
        /// Exact braces span, also used for the anonymous argument when the
        /// resolved path names a callable rather than a struct constructor.
        record_span: Span,
        fields: Vec<StructField>,
        /// Query-only malformed field fragments; strict parsing rejects these.
        recovery: Vec<Span>,
    },
    List(Vec<Expression>),
    Erase {
        ty: Type,
        value: Box<Expression>,
    },
    Match {
        value: Box<Expression>,
        arms: Vec<MatchArm>,
    },
    Group(Box<Expression>),
    Field {
        value: Box<Expression>,
        fields: Vec<Ident>,
    },
    Concat(Vec<Expression>),
}

impl Expression {
    /// Lower a named record application after resolution has identified a
    /// callable. Constructors retain the original expression and authority.
    pub(crate) fn record_call(&self) -> Option<Self> {
        let ExpressionKind::Struct {
            path,
            type_arguments,
            record_span,
            fields,
            recovery,
        } = &self.kind
        else {
            return None;
        };
        if path.segments.is_empty() {
            return None;
        }
        let argument = Self {
            span: *record_span,
            kind: ExpressionKind::Struct {
                path: Path {
                    segments: Vec::new(),
                    span: *record_span,
                },
                type_arguments: Vec::new(),
                record_span: *record_span,
                fields: fields.clone(),
                recovery: recovery.clone(),
            },
        };
        Some(Self {
            span: self.span,
            kind: if type_arguments.is_empty() {
                ExpressionKind::Call {
                    callee: path.clone(),
                    arguments: vec![argument],
                }
            } else {
                ExpressionKind::Apply {
                    callee: Box::new(Self {
                        span: path.span,
                        kind: ExpressionKind::Specialize {
                            function: path.clone(),
                            arguments: type_arguments.clone(),
                        },
                    }),
                    arguments: vec![argument],
                }
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructField {
    pub name: Ident,
    pub value: Expression,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchArm {
    pub pattern: Pattern,
    pub value: Expression,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pattern {
    Literal(Literal),
    Wildcard(Span),
    Path(Path),
    Variant {
        path: Path,
        bindings: Vec<Ident>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Literal {
    Integer(IntegerLiteral),
    String(StringLiteral),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegerLiteral {
    pub source: String,
    pub value: i64,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StringLiteral {
    /// Exact source spelling, including quotes and escapes.
    pub source: String,
    pub parts: Vec<StringPart>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StringPart {
    /// Exact source spelling between interpolations, excluding the outer quotes.
    Text {
        source: String,
        span: Span,
    },
    Interpolation {
        path: Path,
        span: Span,
    },
}

pub(crate) fn decode_text_into(source: &str, result: &mut String) -> Option<()> {
    let mut chars = source.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            result.push(character);
            continue;
        }
        result.push(match chars.next()? {
            '"' => '"',
            '\\' => '\\',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '$' => '$',
            _ => return None,
        });
    }
    Some(())
}
