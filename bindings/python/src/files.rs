//! The operations on files and paths. The Python package knows the numbers and names of each.

use charon::op::Metadata as Found;
use charon_c::host::{Compute, FileRequest, Host, Input, file_kind_name};
use pyo3::prelude::*;

use crate::Engine;

/// The metadata of a file. What the system did not tell is `None`.
#[pyclass(frozen, get_all, module = "charon._native")]
pub(crate) struct Metadata {
    kind: Option<&'static str>,
    permissions: Option<u16>,
    size: Option<u64>,
    links: Option<u32>,
    inode: Option<u64>,
    /// Seconds since 1970 and nanoseconds.
    modified: Option<(i64, u32)>,
}

impl From<&Found> for Metadata {
    fn from(found: &Found) -> Self {
        Self {
            kind: found.kind.map(file_kind_name),
            permissions: found.permissions,
            size: found.size,
            links: found.links,
            inode: found.inode,
            modified: found.modified.map(|time| (time.seconds, time.nanoseconds)),
        }
    }
}

const NOTHING: &[u8] = &[];

/// Start the operation with the C function's name and return its number.
#[expect(clippy::too_many_arguments, reason = "the Python package names them")]
#[expect(clippy::needless_pass_by_value, reason = "pyo3 extracts a list by value")]
#[pyfunction]
#[pyo3(signature = (engine, name, tag, *, file=0, directory=0, path=NOTHING, second=NOTHING,
    offset=0, size=0, flags=0, data=NOTHING, files=Vec::new(), environment=NOTHING))]
pub(crate) fn start(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    name: &str,
    tag: u64,
    file: u64,
    directory: u64,
    path: &[u8],
    second: &[u8],
    offset: u64,
    size: u64,
    flags: u32,
    data: &[u8],
    files: Vec<u64>,
    environment: &[u8],
) -> PyResult<u64> {
    let files = files.as_slice();
    let request = FileRequest {
        file,
        directory,
        path,
        second,
        offset,
        len: size,
        flags,
        data,
        files,
        environment,
    };
    #[expect(unsafe_code, reason = "Python has no word for a function that needs a promise")]
    let submit = |host: &Host| {
        let operation = if name.starts_with("unsafe_") {
            // SAFETY: the method of Python has this name too, and its caller vouches for the command.
            unsafe { request.vouched(name) }
        } else {
            request.operation(name)
        };
        host.submit(operation?, tag)
    };
    engine.get().ask(py, submit).map(|id| id.0)
}

/// Start the function of the C API with this name without `charon_`.
#[pyfunction]
#[pyo3(signature = (engine, name, tag, algorithm, *, der, number, data, key, nonce, associated,
    info, signature))]
#[expect(clippy::too_many_arguments, reason = "the Python package names them")]
pub(crate) fn compute(
    py: Python<'_>,
    engine: &Bound<'_, Engine>,
    name: &str,
    tag: u64,
    algorithm: u32,
    der: bool,
    number: u64,
    data: &[u8],
    key: &[u8],
    nonce: &[u8],
    associated: &[u8],
    info: &[u8],
    signature: &[u8],
) -> PyResult<u64> {
    let input = Input { algorithm, der, number, data, key, nonce, associated, info, signature };
    let submit = |host: &Host| host.submit(input.operation(Compute::named(name)?)?, tag);
    engine.get().ask(py, submit).map(|id| id.0)
}
