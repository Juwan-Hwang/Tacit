//! Tacit UniFFI 绑定代码生成器。
//!
//! 从编译后的 cdylib 库提取 UniFFI metadata，生成 Kotlin/Swift/Python 绑定代码。
//!
//! # 用法
//!
//! ```sh
//! # 先编译 tacit-ffi cdylib
//! cargo build -p tacit-ffi
//!
//! # 生成 Kotlin 绑定
//! cargo run -p tacit-bindgen -- generate --library target/debug/tacit_ffi.dll --language kotlin \
//!     --config crates/tacit-ffi/uniffi.toml --out-dir bindings/kotlin
//!
//! # 生成 Swift 绑定
//! cargo run -p tacit-bindgen -- generate --library target/debug/tacit_ffi.dll --language swift \
//!     --config crates/tacit-ffi/uniffi.toml --out-dir bindings/swift
//! ```
//!
//! iOS: `bindings/ios/scripts/generate-bindings.sh` regenerates the committed
//! Swift bindings (see `bindings/ios/README.md`).
//!
//! # 构建流程
//!
//! 1. `cargo build -p tacit-ffi` 生成动态库（`.dylib` / `.so` / `.dll`）。
//! 2. `cargo run -p tacit-bindgen -- generate ...` 从动态库提取 metadata 生成绑定。
//! 3. 将生成的 `.kt` / `.swift` 文件复制到 Android / iOS 项目中。

use camino::Utf8PathBuf;
use clap::{Parser, Subcommand};
use uniffi_bindgen::bindings::{self, GenerateOptions};

#[derive(Parser)]
#[command(name = "tacit-bindgen")]
#[command(about = "Tacit UniFFI 绑定代码生成器")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 从编译后的库文件生成绑定代码（library mode，推荐）。
    Generate {
        /// 编译后的 tacit-ffi cdylib 库文件路径（.dylib / .so / .dll）。
        #[arg(long)]
        library: String,

        /// 目标语言：kotlin / swift / python。
        #[arg(long)]
        language: String,

        /// 输出目录。
        #[arg(long)]
        out_dir: String,

        /// 可选：uniffi.toml 配置文件路径覆盖。
        #[arg(long)]
        config: Option<String>,

        /// 是否格式化生成的代码（默认 true）。
        #[arg(long, default_value_t = true)]
        format: bool,

        /// Skip running the language formatter (swiftformat / ktlint) on the
        /// output, so the result does not depend on which tools are installed.
        #[arg(long)]
        no_format: bool,
    },
    /// 从 UDL 源文件生成绑定代码（传统模式，需要 .udl 文件）。
    GenerateFromUdl {
        /// tacit-ffi 的 UDL 文件路径。
        #[arg(long)]
        udl: String,

        /// 目标语言：kotlin / swift / python。
        #[arg(long)]
        language: String,

        /// 输出目录。
        #[arg(long)]
        out_dir: String,

        /// 可选：uniffi.toml 配置文件路径。
        #[arg(long)]
        config: Option<String>,

        /// 可选：只为该 crate 生成绑定。
        #[arg(long)]
        crate_name: Option<String>,

        /// 是否格式化生成的代码（默认 true）。
        #[arg(long, default_value_t = true)]
        format: bool,
    },
}

/// 支持的目标语言。
#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetLanguage {
    Kotlin,
    Swift,
    Python,
}

impl std::str::FromStr for TargetLanguage {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "kotlin" | "kt" => Ok(Self::Kotlin),
            "swift" => Ok(Self::Swift),
            "python" | "py" => Ok(Self::Python),
            other => Err(anyhow::anyhow!(
                "不支持的语言: {other}（可选: kotlin, swift, python）"
            )),
        }
    }
}

impl From<TargetLanguage> for bindings::TargetLanguage {
    fn from(lang: TargetLanguage) -> Self {
        match lang {
            TargetLanguage::Kotlin => Self::Kotlin,
            TargetLanguage::Swift => Self::Swift,
            TargetLanguage::Python => Self::Python,
        }
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // library mode 与 UDL 模式都由 `GenerateOptions::source` 区分：
    // 源路径是 cdylib 时读取其中的 metadata，是 `.udl` 时解析 UDL。
    let (lang, options) = match cli.command {
        Commands::Generate {
            library,
            language,
            out_dir,
            config,
            format,
            no_format,
        } => {
            let format = format && !no_format;
            let lang: TargetLanguage = language.parse()?;
            let options = GenerateOptions {
                languages: vec![lang.into()],
                source: Utf8PathBuf::from(library),
                out_dir: Utf8PathBuf::from(out_dir),
                config_override: config.map(Utf8PathBuf::from),
                format,
                ..GenerateOptions::default()
            };
            (lang, options)
        }
        Commands::GenerateFromUdl {
            udl,
            language,
            out_dir,
            config,
            crate_name,
            format,
        } => {
            let lang: TargetLanguage = language.parse()?;
            let options = GenerateOptions {
                languages: vec![lang.into()],
                source: Utf8PathBuf::from(udl),
                out_dir: Utf8PathBuf::from(out_dir),
                config_override: config.map(Utf8PathBuf::from),
                format,
                crate_filter: crate_name,
                ..GenerateOptions::default()
            };
            (lang, options)
        }
    };

    let out_dir = options.out_dir.clone();
    bindings::generate(options)?;
    println!("✓ {lang} 绑定代码已生成到 {out_dir}");
    Ok(())
}

impl std::fmt::Display for TargetLanguage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kotlin => write!(f, "Kotlin"),
            Self::Swift => write!(f, "Swift"),
            Self::Python => write!(f, "Python"),
        }
    }
}
