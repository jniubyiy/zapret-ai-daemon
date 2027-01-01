//! Генерация связей со статической либой zapret2 (libzapret2a.a).
//!
//! Либа собиралась из исходников /opt/zapret2/nfq2 + обёртка ethwrap.c и
//! лежит в /opt/zapret2/lib. Линкуем только на unix-целях: на них есть
//! сам бинарник либы, а на других платформах крейт используется лишь
//! для проверки синтаксиса и тестов без либы.

fn main() {
    let Ok(target) = std::env::var("TARGET") else {
        return;
    };
    if !target.contains("linux") {
        return;
    }

    // Поряток важен для статических либ: сама либа идёт раньше её зависимостей.
    eprintln!("build.rs: линкуем zapret2 из /opt/zapret2/lib");
    println!("cargo:rustc-link-search=native=/opt/zapret2/lib");
    println!("cargo:rustc-link-lib=static=zapret2a");
    println!("cargo:rustc-link-lib=mnl");
    println!("cargo:rustc-link-lib=luajit-5.1");
    println!("cargo:rustc-link-lib=m");
    println!("cargo:rustc-link-lib=z");
}