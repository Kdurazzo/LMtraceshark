// Copyright 2026 TraceShark Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::filter::FilterError;

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    Ident(String),
    Str(String),
    Number(f64),
    Bool(bool),
    And,
    Or,
    Not,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Contains,
    IContains,
    Matches,
    In,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub col: usize,
}

pub fn tokenize(input: &str) -> Result<Vec<Token>, FilterError> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < chars.len() {
        let ch = chars[i];
        let col = i + 1;

        if ch.is_whitespace() {
            i += 1;
            continue;
        }

        match ch {
            '(' => {
                tokens.push(Token { kind: TokenKind::LParen, col });
                i += 1;
            }
            ')' => {
                tokens.push(Token { kind: TokenKind::RParen, col });
                i += 1;
            }
            '{' => {
                tokens.push(Token { kind: TokenKind::LBrace, col });
                i += 1;
            }
            '}' => {
                tokens.push(Token { kind: TokenKind::RBrace, col });
                i += 1;
            }
            ',' => {
                tokens.push(Token { kind: TokenKind::Comma, col });
                i += 1;
            }
            '~' => {
                tokens.push(Token { kind: TokenKind::Matches, col });
                i += 1;
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    tokens.push(Token { kind: TokenKind::And, col });
                    i += 2;
                } else {
                    return Err(FilterError::new("expected '&&' logical AND operator", col));
                }
            }
            '|' => {
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    tokens.push(Token { kind: TokenKind::Or, col });
                    i += 2;
                } else {
                    return Err(FilterError::new("expected '||' logical OR operator", col));
                }
            }
            '=' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    tokens.push(Token { kind: TokenKind::Eq, col });
                    i += 2;
                } else {
                    return Err(FilterError::new(
                        "use '==' for equality comparison (Wireshark display filter syntax)",
                        col,
                    ));
                }
            }
            '!' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    tokens.push(Token { kind: TokenKind::Ne, col });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Not, col });
                    i += 1;
                }
            }
            '>' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    tokens.push(Token { kind: TokenKind::Ge, col });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Gt, col });
                    i += 1;
                }
            }
            '<' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    tokens.push(Token { kind: TokenKind::Le, col });
                    i += 2;
                } else {
                    tokens.push(Token { kind: TokenKind::Lt, col });
                    i += 1;
                }
            }
            '"' | '\'' => {
                let quote = ch;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let c = chars[i];
                    if c == '\\' && i + 1 < chars.len() {
                        let next = chars[i + 1];
                        match next {
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'r' => s.push('\r'),
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            '\'' => s.push('\''),
                            other => {
                                s.push('\\');
                                s.push(other);
                            }
                        }
                        i += 2;
                    } else if c == quote {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        s.push(c);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(FilterError::new("unterminated string literal", col));
                }
                tokens.push(Token { kind: TokenKind::Str(s), col });
            }
            c if c.is_ascii_digit()
                || (c == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()) =>
            {
                let start = i;
                if c == '-' {
                    i += 1;
                }
                let mut has_dot = false;
                while i < chars.len() {
                    let nc = chars[i];
                    if nc.is_ascii_digit() {
                        i += 1;
                    } else if nc == '.' && !has_dot {
                        has_dot = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                let num_str: String = chars[start..i].iter().collect();
                let val: f64 = num_str.parse().map_err(|_| {
                    FilterError::new(format!("invalid numeric literal '{}'", num_str), col)
                })?;
                tokens.push(Token { kind: TokenKind::Number(val), col });
            }
            c if is_ident_start(c) => {
                let start = i;
                while i < chars.len() && is_ident_cont(chars[i]) {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let kind = match word.to_ascii_lowercase().as_str() {
                    "and" => TokenKind::And,
                    "or" => TokenKind::Or,
                    "not" => TokenKind::Not,
                    "eq" => TokenKind::Eq,
                    "ne" => TokenKind::Ne,
                    "gt" => TokenKind::Gt,
                    "ge" => TokenKind::Ge,
                    "lt" => TokenKind::Lt,
                    "le" => TokenKind::Le,
                    "contains" => TokenKind::Contains,
                    "icontains" => TokenKind::IContains,
                    "matches" => TokenKind::Matches,
                    "in" => TokenKind::In,
                    "true" => TokenKind::Bool(true),
                    "false" => TokenKind::Bool(false),
                    _ => TokenKind::Ident(word),
                };
                tokens.push(Token { kind, col });
            }
            other => {
                return Err(FilterError::new(
                    format!("unexpected character '{}'", other),
                    col,
                ));
            }
        }
    }

    Ok(tokens)
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_cont(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-'
}
