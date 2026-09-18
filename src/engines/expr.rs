use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExprError {
    #[error("invalid expression: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Number(f64),
    String(String),
    True,
    False,
    Null,
    Dot,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    And,
    Or,
    Not,
    LParen,
    RParen,
}

struct Lexer<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn next_token(&mut self) -> Result<Option<Token>, ExprError> {
        self.skip_ws();
        let Some(c) = self.peek() else {
            return Ok(None);
        };
        match c {
            b'.' => {
                self.bump();
                Ok(Some(Token::Dot))
            }
            b'(' => {
                self.bump();
                Ok(Some(Token::LParen))
            }
            b')' => {
                self.bump();
                Ok(Some(Token::RParen))
            }
            b'=' if self.input.get(self.pos + 1) == Some(&b'=') => {
                self.pos += 2;
                Ok(Some(Token::Eq))
            }
            b'!' if self.input.get(self.pos + 1) == Some(&b'=') => {
                self.pos += 2;
                Ok(Some(Token::Ne))
            }
            b'!' => {
                self.bump();
                Ok(Some(Token::Not))
            }
            b'>' if self.input.get(self.pos + 1) == Some(&b'=') => {
                self.pos += 2;
                Ok(Some(Token::Ge))
            }
            b'>' => {
                self.bump();
                Ok(Some(Token::Gt))
            }
            b'<' if self.input.get(self.pos + 1) == Some(&b'=') => {
                self.pos += 2;
                Ok(Some(Token::Le))
            }
            b'<' => {
                self.bump();
                Ok(Some(Token::Lt))
            }
            b'&' if self.input.get(self.pos + 1) == Some(&b'&') => {
                self.pos += 2;
                Ok(Some(Token::And))
            }
            b'|' if self.input.get(self.pos + 1) == Some(&b'|') => {
                self.pos += 2;
                Ok(Some(Token::Or))
            }
            b'"' | b'\'' => {
                let quote = self.bump().unwrap();
                let mut s = String::new();
                while let Some(ch) = self.bump() {
                    if ch == quote {
                        return Ok(Some(Token::String(s)));
                    }
                    s.push(ch as char);
                }
                Err(ExprError::Invalid("unterminated string".into()))
            }
            b'0'..=b'9' => {
                let start = self.pos;
                while matches!(self.peek(), Some(b'0'..=b'9' | b'.')) {
                    self.bump();
                }
                let raw = std::str::from_utf8(&self.input[start..self.pos]).unwrap();
                let n: f64 = raw
                    .parse()
                    .map_err(|_| ExprError::Invalid(format!("bad number {raw}")))?;
                Ok(Some(Token::Number(n)))
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = self.pos;
                while matches!(
                    self.peek(),
                    Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_')
                ) {
                    self.bump();
                }
                let ident = std::str::from_utf8(&self.input[start..self.pos])
                    .unwrap()
                    .to_string();
                Ok(Some(match ident.as_str() {
                    "true" => Token::True,
                    "false" => Token::False,
                    "null" => Token::Null,
                    "and" | "AND" => Token::And,
                    "or" | "OR" => Token::Or,
                    "not" | "NOT" => Token::Not,
                    _ => Token::Ident(ident),
                }))
            }
            _ => Err(ExprError::Invalid(format!(
                "unexpected character {}",
                c as char
            ))),
        }
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn parse(expr: &str) -> Result<Ast, ExprError> {
        let mut lexer = Lexer::new(expr);
        let mut tokens = Vec::new();
        while let Some(tok) = lexer.next_token()? {
            tokens.push(tok);
        }
        let mut parser = Parser { tokens, pos: 0 };
        let ast = parser.parse_or()?;
        if parser.pos != parser.tokens.len() {
            return Err(ExprError::Invalid("trailing tokens".into()));
        }
        Ok(ast)
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned()?;
        self.pos += 1;
        Some(tok)
    }

    fn parse_or(&mut self) -> Result<Ast, ExprError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.bump();
            let right = self.parse_and()?;
            left = Ast::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Ast, ExprError> {
        let mut left = self.parse_cmp()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.bump();
            let right = self.parse_cmp()?;
            left = Ast::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_cmp(&mut self) -> Result<Ast, ExprError> {
        let left = self.parse_unary()?;
        let op = match self.peek() {
            Some(Token::Eq) => CmpOp::Eq,
            Some(Token::Ne) => CmpOp::Ne,
            Some(Token::Gt) => CmpOp::Gt,
            Some(Token::Ge) => CmpOp::Ge,
            Some(Token::Lt) => CmpOp::Lt,
            Some(Token::Le) => CmpOp::Le,
            _ => return Ok(left),
        };
        self.bump();
        let right = self.parse_unary()?;
        Ok(Ast::Cmp(Box::new(left), op, Box::new(right)))
    }

    fn parse_unary(&mut self) -> Result<Ast, ExprError> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.bump();
            return Ok(Ast::Not(Box::new(self.parse_unary()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Ast, ExprError> {
        match self.bump() {
            Some(Token::True) => Ok(Ast::Literal(Value::Bool(true))),
            Some(Token::False) => Ok(Ast::Literal(Value::Bool(false))),
            Some(Token::Null) => Ok(Ast::Literal(Value::Null)),
            Some(Token::Number(n)) => Ok(Ast::Literal(json_number(n))),
            Some(Token::String(s)) => Ok(Ast::Literal(Value::String(s))),
            Some(Token::Ident(name)) => {
                let mut path = vec![name];
                while matches!(self.peek(), Some(Token::Dot)) {
                    self.bump();
                    match self.bump() {
                        Some(Token::Ident(part)) => path.push(part),
                        _ => {
                            return Err(ExprError::Invalid("expected identifier after '.'".into()))
                        }
                    }
                }
                Ok(Ast::Path(path))
            }
            Some(Token::LParen) => {
                let inner = self.parse_or()?;
                if !matches!(self.bump(), Some(Token::RParen)) {
                    return Err(ExprError::Invalid("expected ')'".into()));
                }
                Ok(inner)
            }
            other => Err(ExprError::Invalid(format!("unexpected token {other:?}"))),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone)]
enum Ast {
    Literal(Value),
    Path(Vec<String>),
    Not(Box<Ast>),
    And(Box<Ast>, Box<Ast>),
    Or(Box<Ast>, Box<Ast>),
    Cmp(Box<Ast>, CmpOp, Box<Ast>),
}

fn json_number(n: f64) -> Value {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        Value::from(n as i64)
    } else {
        Value::from(n)
    }
}

fn lookup(ctx: &Value, path: &[String]) -> Value {
    let mut cur = ctx;
    for key in path {
        match cur {
            Value::Object(map) => {
                if let Some(next) = map.get(key) {
                    cur = next;
                } else {
                    return Value::Null;
                }
            }
            _ => return Value::Null,
        }
    }
    cur.clone()
}

fn as_bool(value: &Value) -> bool {
    match value {
        Value::Bool(b) => *b,
        Value::Null => false,
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn num(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::Bool(true) => Some(1.0),
        Value::Bool(false) => Some(0.0),
        Value::Null => Some(0.0),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn eval_ast(ast: &Ast, ctx: &Value) -> Value {
    match ast {
        Ast::Literal(v) => v.clone(),
        Ast::Path(path) => lookup(ctx, path),
        Ast::Not(inner) => Value::Bool(!as_bool(&eval_ast(inner, ctx))),
        Ast::And(l, r) => Value::Bool(as_bool(&eval_ast(l, ctx)) && as_bool(&eval_ast(r, ctx))),
        Ast::Or(l, r) => Value::Bool(as_bool(&eval_ast(l, ctx)) || as_bool(&eval_ast(r, ctx))),
        Ast::Cmp(l, op, r) => {
            let lv = eval_ast(l, ctx);
            let rv = eval_ast(r, ctx);
            Value::Bool(compare(&lv, *op, &rv))
        }
    }
}

fn compare(left: &Value, op: CmpOp, right: &Value) -> bool {
    match op {
        CmpOp::Eq => values_equal(left, right),
        CmpOp::Ne => !values_equal(left, right),
        CmpOp::Gt => num(left).zip(num(right)).is_some_and(|(a, b)| a > b),
        CmpOp::Ge => num(left).zip(num(right)).is_some_and(|(a, b)| a >= b),
        CmpOp::Lt => num(left).zip(num(right)).is_some_and(|(a, b)| a < b),
        CmpOp::Le => num(left).zip(num(right)).is_some_and(|(a, b)| a <= b),
    }
}

fn values_equal(left: &Value, right: &Value) -> bool {
    if left == right {
        return true;
    }
    // Security-conservative: missing boolean fields behave as false.
    if (left.is_null() && matches!(right, Value::Bool(false)))
        || (right.is_null() && matches!(left, Value::Bool(false)))
    {
        return true;
    }
    if let (Some(a), Some(b)) = (num(left), num(right)) {
        return (a - b).abs() < f64::EPSILON;
    }
    false
}

pub fn eval_bool(expr: &str, ctx: &Value) -> Result<bool, ExprError> {
    let ast = Parser::parse(expr)?;
    Ok(as_bool(&eval_ast(&ast, ctx)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evaluates_nested_boolean_paths() {
        let ctx = json!({
            "element": {
                "internet_exposed": true,
                "authentication": { "required": false }
            }
        });
        assert!(eval_bool("element.internet_exposed == true", &ctx).unwrap());
        assert!(eval_bool("element.authentication.required == false", &ctx).unwrap());
        assert!(eval_bool(
            "element.internet_exposed == true && element.authentication.required == false",
            &ctx
        )
        .unwrap());
    }

    #[test]
    fn missing_bool_equals_false() {
        let ctx = json!({"element": {"name": "api"}});
        assert!(eval_bool("element.authentication.required == false", &ctx).unwrap());
    }

    #[test]
    fn word_operators_and_or_not() {
        let ctx = json!({
            "element": {
                "internet_exposed": true,
                "authentication": { "required": false }
            }
        });
        assert!(eval_bool(
            "element.internet_exposed == true and element.authentication.required == false",
            &ctx
        )
        .unwrap());
        assert!(eval_bool(
            "element.authentication.required == true or element.internet_exposed == true",
            &ctx
        )
        .unwrap());
        assert!(eval_bool("not element.authentication.required", &ctx).unwrap());
        assert!(!eval_bool("not element.internet_exposed", &ctx).unwrap());
    }
}
