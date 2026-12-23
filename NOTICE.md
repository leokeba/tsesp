# Üçüncü taraf kod

Proje MIT lisanslı. İçindeki tek türetilmiş kod parçası:

**`src/x25519.c`** — Curve25519 Montgomery merdiveni TweetNaCl'den türetilmiştir
(Daniel J. Bernstein, Bernard van Gastel, Wesley Janssen, Tanja Lange,
Peter Schwabe, Sjaak Smetsers). TweetNaCl **public domain**'dir, yani MIT ile
birleştirilmesinde kısıtlama yoktur.

Alan aritmetiği (on 25.5-bit limb, `fe_25_5`) libsodium'un ref10
uyarlamasından alınmıştır (https://github.com/jedisct1/libsodium,
`crypto_core/ed25519/ref10/fe_25_5/` ve
`include/sodium/private/ed25519_ref10_fe_25_5.h`). libsodium **ISC
lisanslıdır**; ISC, MIT ile birleştirilmesine izin verir.

libsodium'un telif ve izin metni:

```
ISC License

Copyright (c) 2013-2026
Frank Denis <j at pureftpd dot org>

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

Geri kalan her şey bu proje için yazılmıştır. BLAKE2s (RFC 7693),
ChaCha20-Poly1305 (RFC 8439), HPACK (RFC 7541), HTTP/2 (RFC 7540) ve
STUN (RFC 8489) ilgili RFC'lerden uygulanmıştır — RFC metinleri
telif kısıtı getirmez.

`src/hpack_tables.c` ve `host/hpack_vectors.c` dosyaları `tools/` altındaki
betiklerle RFC 7541'in metninden **üretilmiştir**, elle yazılmamıştır.

Tailscale'in wire protokolü (ts2021) kendi açık kaynak istemcisinin
(BSD-3-Clause) davranışı incelenerek uygulanmıştır; bu projeye Tailscale'den
kod kopyalanmamıştır. Proje Tailscale Inc. ile ilişkili değildir ve onun
tarafından onaylanmamıştır.
