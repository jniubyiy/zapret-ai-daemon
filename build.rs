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

    println!("линк-аргс=-L/opt/zapret2/lib");
    println!("линк-аргс=-lzapret2a");
    println!("линк-аргс=-lluajit-5.1");
    println!("линк-аргс=-lm");
    println!("линк-аргс=-lz");
}