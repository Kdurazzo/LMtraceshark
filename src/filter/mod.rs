// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

//! Wireshark-inspired Display Filter DSL (`dfilter`) compiler and evaluator.
//!
//! Supports dotted protocol fields, numeric/string/boolean comparisons, `contains`,
//! `icontains`, `matches` (regex), set membership `in { ... }`, boolean combinators
//! (`&&`/`and`, `||`/`or`, `!`/`not`), parentheses, and bare field-existence expressions.

pub mod eval;
pub mod fields;
pub mod lexer;
pub mod parser;

use crate::model::SealedRecord;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterValidation {
    pub valid: bool,
    pub normalized: Option<String>,
    pub error: Option<String>,
    pub column: Option<usize>,
}

/// Compiled display filter ready for high-speed evaluation over thousands of trace frames.
#[derive(Debug, Clone)]
pub struct CompiledFilter {
    pub expr: Option<parser::Expr>,
    pub source: String,
}

impl CompiledFilter {
    /// Compile a display filter string into a validated AST. An empty string matches all frames.
    pub fn compile(input: &str) -> Result<Self, FilterError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Ok(Self {
                expr: None,
                source: String::new(),
            });
        }
        let tokens = lexer::tokenize(trimmed)?;
        let expr = parser::parse(&tokens)?;
        Ok(Self {
            expr: Some(expr),
            source: trimmed.to_string(),
        })
    }

    /// Evaluate the compiled filter against a sealed trace record.
    pub fn matches(&self, record: &SealedRecord) -> bool {
        match &self.expr {
            None => true,
            Some(expr) => eval::eval_expr(expr, record),
        }
    }

    pub fn validate(input: &str) -> FilterValidation {
        match Self::compile(input) {
            Ok(compiled) => FilterValidation {
                valid: true,
                normalized: Some(compiled.source),
                error: None,
                column: None,
            },
            Err(err) => FilterValidation {
                valid: false,
                normalized: None,
                error: Some(err.message),
                column: Some(err.column),
            },
        }
    }
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("Filter syntax error at column {column}: {message}")]
pub struct FilterError {
    pub message: String,
    pub column: usize,
}

impl FilterError {
    pub fn new(message: impl Into<String>, column: usize) -> Self {
        Self {
            message: message.into(),
            column,
        }
    }
}
