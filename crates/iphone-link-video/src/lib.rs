//! Video pipeline for iPhone Link: Direct3D 11 hardware context, Media Foundation decoder,
//! auto-rotation, edge cropping, and Liquid Glass shaders.

pub mod autorotate;
pub mod d3d11_context;
pub mod mf_decoder;
pub mod nv12_hd_shader;
pub mod vcam_host;
pub mod video_hwnd;

#[cfg(test)]
mod prop_tests;

pub use video_hwnd::{StageKeyCallback, StageKeyEvent, StagePointerCallback, StagePointerEvent};
