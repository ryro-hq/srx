//! Location in the saved project entry that declared an input.
use std::fmt;

use syrox_lang::{
    line_index::{LineIndex, PositionEncoding},
    source::{Source, Span},
};

#[derive(Clone, Debug)]
pub struct InputSite {
    pub source: Source,
    pub span: Span,
}

impl InputSite {
    #[cfg(target_os = "linux")]
    pub(super) fn new(source: &Source, span: Span) -> Self {
        Self {
            source: source.clone(),
            span,
        }
    }
}

impl fmt::Display for InputSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.source.name())?;
        let lines = LineIndex::new(&self.source);
        if let (Some(start), Some(end)) = (
            lines.position(self.span.start(), PositionEncoding::Utf8),
            lines.position(self.span.end(), PositionEncoding::Utf8),
        ) {
            write!(
                f,
                ":{}:{}-{}:{}",
                start.line + 1,
                start.character + 1,
                end.line + 1,
                end.character + 1
            )?;
        }
        Ok(())
    }
}
