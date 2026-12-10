# Sorumluluk reddi / Disclaimer

**Türkçe** | [English](#english)

---

## Türkçe

> **Bu metin bir hukukçu tarafından incelenmemiştir.** Yazarlar hukukçu değildir.

Umay, [MIT](LICENSE-MIT) veya [Apache-2.0](LICENSE-APACHE) lisansı (ikisinden biri, sizin seçiminiz) altında dağıtılır. Bu metin lisansların yerine geçmez; seçtiğiniz lisanstaki garanti reddi ve sorumluluk sınırlaması (MIT lisansının ikinci paragrafı; Apache-2.0 madde 7 ve 8) geçerlidir. Türkçe ve İngilizce bölümler aynı şeyi söylemek için yazılmıştır.

### Durum

- Umay deneysel bir yazılımdır ve geliştirilmesi sürmektedir. Hata içerebilir.
- **Umay bağımsız bir denetimden geçmedi.**
- Umay, yerleşik ve denetimden geçmiş parola yöneticilerinin dengi değildir; onların yerine geçtiği iddia edilmez.
- Umay güvenlik açığı bulunmadığını vaat etmez; sunduğu şey bir süreçtir (denetlenmiş kütüphaneler, küçük saldırı yüzeyi, fuzzing, tehdit modeli). Neyi korumadığımız `SECURITY.md` ve `docs/THREAT_MODEL.md` içinde yazılıdır.

### Garanti verilmez

Yazılım "olduğu gibi" sunulur. Açık ya da zımni hiçbir garanti verilmez; buna satılabilirlik, belirli bir amaca uygunluk ve hak ihlali yapmama garantileri dahildir. Umay'ı kullanmanın ya da ona güvenmenin uygun olup olmadığına karar vermek ve bunun risklerini üstlenmek size aittir.

### Sizin sorumluluğunuz

- Yedek almak sizin sorumluluğunuzdadır: Kurtarma Kiti'ni (Recovery Kit) güvenli bir yerde saklayın ve şifreli bir dışa aktarma yedeği (`umay export backup`) tutun. Ana parolayı unutursanız ya da Secret Key'i Kurtarma Kiti ile birlikte kaybederseniz kasanızı kimse (yazarlar dahil) kurtaramaz.
- Önemli parolalarınızı yalnızca Umay'da tutmayın; başka bir yerde de bir kopyasını saklayın.
- Umay'a güvenme kararı sizindir.

### Sorumluluğun sınırı

Yazarlar ve katkıda bulunanlar, Umay'ın kullanımından ya da kullanılamamasından doğan zararlardan (veri veya parola kaybı, kasaya yetkisiz erişim, doğrudan ya da dolaylı her türlü zarar dahil) **yürürlükteki hukukun izin verdiği ölçüde** sorumlu tutulamaz.

Bu sınırlama, hukukun sorumsuzluk anlaşmasına izin vermediği hallerde uygulanmaz. Örneğin Türk Borçlar Kanunu (TBK) md. 115 uyarınca, önceden yapılan bir anlaşmayla kast ya da ağır kusurdan doğan sorumluluk kaldırılamaz; böyle bir şart kesin olarak hükümsüzdür. Bu metin kast veya ağır kusur için sorumluluğu kaldırmaya çalışmaz.

### Kişisel veriler

Umay kişisel veri toplamaz: sunucu, hesap, telemetri ya da çökme raporu yoktur. Ayrıntı için [SECURITY.md](SECURITY.md) içindeki "Privacy" bölümüne bakın.

Kaldırma adımları için [docs/UNINSTALL.md](docs/UNINSTALL.md) dosyasına bakın.

---

## English

> **This text has not been reviewed by a lawyer.** The authors are not lawyers.

Umay is distributed under the [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) licence (either one, at your option). This text does not replace the licences; the warranty disclaimer and limitation of liability in the licence you chose govern (the second paragraph of the MIT licence; sections 7 and 8 of Apache-2.0). The Turkish and English sections are meant to say the same thing.

### Status

- Umay is experimental software and is still under development. It may contain bugs.
- **Umay has not been independently audited.**
- Umay is not equivalent to established, audited password managers and is not claimed to replace them.
- Umay does not promise freedom from vulnerabilities; what it offers is a process (audited libraries, a small attack surface, fuzzing, a threat model). What we do not protect against is written in `SECURITY.md` and `docs/THREAT_MODEL.md`.

### No warranty

The software is provided "as is", without warranty of any kind, express or implied, including the warranties of merchantability, fitness for a particular purpose and non-infringement. Deciding whether it is appropriate to use or rely on Umay, and bearing the risks of doing so, is up to you.

### Your responsibility

- Backups are your responsibility: keep your Recovery Kit in a safe place and keep an encrypted export backup (`umay export backup`). If you forget the master password, or lose the Secret Key and the Recovery Kit together, nobody (including the authors) can recover your vault.
- Do not keep important passwords only in Umay; keep a copy somewhere else as well.
- The decision to rely on Umay is yours.

### Limitation of liability

To the extent permitted by applicable law, the authors and contributors are not liable for any damages arising from the use of, or inability to use, Umay, including loss of data or passwords, unauthorised access to a vault, and any direct or indirect damages.

This limitation does not apply where the law does not allow liability to be excluded. For example, under Turkish law (Turkish Code of Obligations, TBK art. 115), an agreement made in advance cannot exclude liability for intent or gross negligence, and such a clause is void. This text does not try to exclude liability for intent or gross negligence.

### Personal data

Umay collects no personal data: there is no server, account, telemetry or crash reporting. See the "Privacy" section of [SECURITY.md](SECURITY.md).

For removal steps, see [docs/UNINSTALL.md](docs/UNINSTALL.md).
