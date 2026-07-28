//! `/3417` Luminaire Asset — inventory, not telemetry.

use crate::model::{Access, DataType, Object, ResourceDef, ResourceValue};
use crate::{Error, Path};

use super::{def, registry};

/// `/3417` Luminaire Asset (registry object version 1.0).
///
/// What the luminaire *is*, recorded once and read back. `/1` Asset GTIN is the single
/// mandatory resource; the two optional ones are here because they are a different type
/// mix from `/3416`, which is the point of having a second object before GEN1.2
/// (`task-100`) — a suite that checks declared types needs something to disagree about.
pub struct LuminaireAsset<'a> {
    /// `/3417/0/1` — Asset GTIN, the trade item number of the luminaire.
    pub asset_gtin: &'a str,
    /// `/3417/0/2` — year of manufacture.
    pub year_of_manufacture: i64,
    /// `/3417/0/13` — free-form luminaire identification.
    pub identification: &'a str,
}

impl<'a> LuminaireAsset<'a> {
    /// Record one luminaire's inventory data.
    pub const fn new(
        asset_gtin: &'a str,
        year_of_manufacture: i64,
        identification: &'a str,
    ) -> Self {
        Self {
            asset_gtin,
            year_of_manufacture,
            identification,
        }
    }
}

const ASSET_RESOURCES: &[ResourceDef] = &[
    def(1, Access::R, DataType::String),   // Asset GTIN (mandatory)
    def(2, Access::RW, DataType::Integer), // Year of manufacture
    def(13, Access::R, DataType::String),  // Luminaire identification
];

impl Object for LuminaireAsset<'_> {
    fn id(&self) -> u16 {
        registry::LUMINAIRE_ASSET
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        ASSET_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(1) => Ok(ResourceValue::Str(self.asset_gtin)),
            Some(2) => Ok(ResourceValue::Int(self.year_of_manufacture)),
            Some(13) => Ok(ResourceValue::Str(self.identification)),
            _ => Err(Error::NotFound),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        match (path.resource(), value) {
            (Some(2), ResourceValue::Int(year)) => {
                self.year_of_manufacture = year;
                Ok(())
            }
            (Some(2), _) => Err(Error::TypeMismatch),
            _ => Err(Error::NotAllowed),
        }
    }
}
