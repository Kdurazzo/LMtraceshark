// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::filter::lexer::{Token, TokenKind};
use crate::filter::FilterError;
use regex::Regex;

#[derive(Debug, Clone)]
pub enum Literal {
    Str(String),
    Number(f64),
    Bool(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Contains,
    IContains,
}

#[derive(Debug, Clone)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Exists(String),
    Compare {
        field: String,
        op: CompareOp,
        value: Literal,
    },
    Matches {
        field: String,
        regex: Regex,
    },
    InSet {
        field: String,
        values: Vec<Literal>,
    },
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

pub fn parse(tokens: &[Token]) -> Result<Expr, FilterError> {
    let mut p = Parser { tokens, pos: 0 };
    let expr = p.parse_or()?;
    if let Some(tok) = p.peek() {
        return Err(FilterError::new(
            format!("unexpected trailing token '{:?}'", tok.kind),
            tok.col,
        ));
    }
    Ok(expr)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let t = self.tokens.get(self.pos);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_or(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Or)) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.parse_not()?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::And)) {
            self.next();
            let right = self.parse_not()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, FilterError> {
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Not)) {
            self.next();
            let inner = self.parse_not()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, FilterError> {
        let Some(tok) = self.peek() else {
            return Err(FilterError::new("unexpected end of filter expression", 1));
        };

        if matches!(tok.kind, TokenKind::LParen) {
            let open_col = tok.col;
            self.next();
            let expr = self.parse_or()?;
            match self.next() {
                Some(t) if matches!(t.kind, TokenKind::RParen) => Ok(expr),
                _ => Err(FilterError::new(
                    "missing closing ')' for parenthesized expression",
                    open_col,
                )),
            }
        } else {
            self.parse_predicate()
        }
    }

    fn parse_predicate(&mut self) -> Result<Expr, FilterError> {
        let tok = self
            .next()
            .ok_or_else(|| FilterError::new("expected field name", 1))?;

        let field = match &tok.kind {
            TokenKind::Ident(name) => name.clone(),
            _ => {
                return Err(FilterError::new(
                    format!("expected field identifier, found '{:?}'", tok.kind),
                    tok.col,
                ))
            }
        };

        let Some(op_tok) = self.peek() else {
            return Ok(Expr::Exists(field));
        };

        match &op_tok.kind {
            TokenKind::Eq
            | TokenKind::Ne
            | TokenKind::Gt
            | TokenKind::Ge
            | TokenKind::Lt
            | TokenKind::Le
            | TokenKind::Contains
            | TokenKind::IContains => {
                let op = match op_tok.kind {
                    TokenKind::Eq => CompareOp::Eq,
                    TokenKind::Ne => CompareOp::Ne,
                    TokenKind::Gt => CompareOp::Gt,
                    TokenKind::Ge => CompareOp::Ge,
                    TokenKind::Lt => CompareOp::Lt,
                    TokenKind::Le => CompareOp::Le,
                    TokenKind::Contains => CompareOp::Contains,
                    TokenKind::IContains => CompareOp::IContains,
                    _ => unreachable!(),
                };
                self.next();
                let value = self.parse_literal()?;
                Ok(Expr::Compare { field, op, value })
            }
            TokenKind::Matches => {
                let col = op_tok.col;
                self.next();
                let lit = self.parse_literal()?;
                let pattern = match lit {
                    Literal::Str(s) => s,
                    _ => {
                        return Err(FilterError::new(
                            "'matches' operator requires a quoted regex string",
                            col,
                        ))
                    }
                };
                let regex = Regex::new(&pattern)
                    .map_err(|e| FilterError::new(format!("invalid regex '{}': {}", pattern, e), col))?;
                Ok(Expr::Matches { field, regex })
            }
            TokenKind::In => {
                let col = op_tok.col;
                self.next();
                match self.next() {
                    Some(t) if matches!(t.kind, TokenKind::LBrace) => {}
                    _ => {
                        return Err(FilterError::new(
                            "expected '{' after 'in' operator, e.g. llm.provider in {\"anthropic\", \"openai\"}",
                            col,
                        ))
                    }
                }
                let mut values = Vec::new();
                while let Some(t) = self.peek() {
                    if matches!(t.kind, TokenKind::RBrace) {
                        self.next();
                        return Ok(Expr::InSet { field, values });
                    }
                    values.push(self.parse_literal()?);
                    if matches!(self.peek().map(|x| &x.kind), Some(TokenKind::Comma)) {
                        self.next();
                    }
                }
                Err(FilterError::new("missing closing '}' for 'in { ... }' set", col))
            }
            _ => Ok(Expr::Exists(field)),
        }
    }

    fn parse_literal(&mut self) -> Result<Literal, FilterError> {
        let tok = self
            .next()
            .ok_or_else(|| FilterError::new("expected comparison value", 1))?;
        match &tok.kind {
            TokenKind::Str(s) => Ok(Literal::Str(s.clone())),
            TokenKind::Number(n) => Ok(Literal::Number(*n)),
            TokenKind::Bool(b) => Ok(Literal::Bool(*b)),
            // Allow bare unquoted identifiers on RHS as convenience strings (e.g. llm.provider == anthropic)
            TokenKind::Ident(s) => Ok(Literal::Str(s.clone())),
            _ => Err(FilterError::new(
                format!("expected literal value, found '{:?}'", tok.kind),
                tok.col,
            )),
        }
    }
}
