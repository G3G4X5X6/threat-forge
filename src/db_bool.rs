use serde::{Deserialize, Serialize};
use sqlx::any::{Any, AnyTypeInfo, AnyTypeInfoKind};
use sqlx::database::Database;
use sqlx::decode::Decode;
use sqlx::encode::{Encode, IsNull};
use sqlx::error::BoxDynError;
use sqlx::types::Type;
use sqlx::ValueRef;
use utoipa::ToSchema;

/// Boolean column that decodes from both Postgres `BOOLEAN` and SQLite `INTEGER` 0/1
/// through sqlx's `Any` driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct DbBool(pub bool);

impl DbBool {
    pub const FALSE: Self = Self(false);
    pub const TRUE: Self = Self(true);

    pub fn as_bool(self) -> bool {
        self.0
    }
}

impl Default for DbBool {
    fn default() -> Self {
        Self(false)
    }
}

impl From<bool> for DbBool {
    fn from(value: bool) -> Self {
        Self(value)
    }
}

impl From<DbBool> for bool {
    fn from(value: DbBool) -> Self {
        value.0
    }
}

impl std::ops::Deref for DbBool {
    type Target = bool;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Type<Any> for DbBool {
    fn type_info() -> AnyTypeInfo {
        AnyTypeInfo {
            kind: AnyTypeInfoKind::Bool,
        }
    }

    fn compatible(ty: &AnyTypeInfo) -> bool {
        matches!(
            ty.kind,
            AnyTypeInfoKind::Bool
                | AnyTypeInfoKind::SmallInt
                | AnyTypeInfoKind::Integer
                | AnyTypeInfoKind::BigInt
                | AnyTypeInfoKind::Null
        )
    }
}

impl<'q> Encode<'q, Any> for DbBool {
    fn encode_by_ref(
        &self,
        buf: &mut <Any as Database>::ArgumentBuffer<'q>,
    ) -> Result<IsNull, BoxDynError> {
        <bool as Encode<'q, Any>>::encode_by_ref(&self.0, buf)
    }
}

impl<'r> Decode<'r, Any> for DbBool {
    fn decode(value: <Any as Database>::ValueRef<'r>) -> Result<Self, BoxDynError> {
        match value.type_info().kind {
            AnyTypeInfoKind::Bool => Ok(Self(<bool as Decode<'r, Any>>::decode(value)?)),
            AnyTypeInfoKind::SmallInt | AnyTypeInfoKind::Integer | AnyTypeInfoKind::BigInt => {
                Ok(Self(<i64 as Decode<'r, Any>>::decode(value)? != 0))
            }
            AnyTypeInfoKind::Null => Ok(Self(false)),
            other => Err(format!("cannot decode DbBool from {other:?}").into()),
        }
    }
}
