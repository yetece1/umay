// Turkish catalogue. A key missing here is a type error (see i18n.ts).
import type en from "./en.ts";

export default {
  "app.title": "Umay",
  "loading": "Yükleniyor…",
  "popup.experimental": "Deneysel sürüm · hata içerebilir",
  "unpaired.body": "Bu tarayıcı henüz Umay'a bağlı değil.",
  "unpaired.connect": "Umay'a bağlan",
  "unreachable.body":
    "Umay'a ulaşılamıyor. Umay uygulamasından tarayıcı desteğini kurun ya da umay browser install komutunu çalıştırın. Flatpak veya Snap olarak kurulan tarayıcılar desteklenmez.",
  "locked.body": "Umay uygulamasında ya da umay unlock ile kilidi açın.",
  "mismatch.body":
    "Umay güncellendi ya da iki kez kuruldu: Umay uygulamasından tarayıcı desteğini yeniden kurun.",
  "error.body": "Bir şeyler ters gitti. Yeniden deneyin.",
  "noPage.body": "Umay yalnızca web sayfalarındaki girişleri doldurur.",
  "page.punycode":
    "Bu adres benzer görünen karakterler (punycode) içeriyor: doldurmadan önce kontrol edin.",
  "page.http": "Bu sayfa şifreli değil (http).",
  "row.vault": "Kasa: {name}",
  "row.fill": "Doldur",
  "row.fillAnyway": "Yine de doldur",
  "row.downgrade": "https için kaydedilmiş; bu sayfa http",
  "row.copyAnyway": "Yine de kopyala",
  "row.copyUser": "Kullanıcı adını kopyala",
  "row.copyPassword": "Parolayı kopyala",
  "row.copyCode": "Kod",
  "list.truncated": "Daha fazla giriş eşleşiyor; en iyileri gösteriliyor.",
  "list.empty": "Bu site için giriş yok.",
  "outcome.nothing": "Bu sayfada giriş formu bulunamadı.",
  "outcome.originChanged": "Sayfa değişti. Umay'ı yeniden açın.",
  "outcome.copied": "Kopyalandı. {secs} sn sonra temizlenecek.",
  "outcome.copyUnavailable": "Umay bu sistemde panoya erişemiyor (kullanılabilir bir pano yardımcısı yok).",
  "outcome.notFound": "Bu giriş artık bu sayfayla eşleşmiyor.",
  "pair.title": "Bu tarayıcıyı Umay'a bağla",
  "pair.start": "Bu tarayıcıyı Umay'a bağla",
  "pair.starting": "Başlatılıyor…",
  "pair.codeHelp":
    "Bu kodu Umay'a yazın: Umay uygulamasının penceresine ya da umay browser pair komutuna.",
  "pair.paired": "Bağlandı. Bu sekmeyi kapatabilirsiniz.",
  "pair.rejected": "Bağlantı Umay'da reddedildi.",
  "pair.expired": "Kodun süresi doldu.",
  "pair.retry": "Yeniden dene",
  "pair.failed":
    "Eşleştirme başlatılamadı. Umay'ın kurulu ve çalışır durumda olduğundan emin olun, sonra yeniden deneyin.",
} satisfies Record<keyof typeof en, string>;
