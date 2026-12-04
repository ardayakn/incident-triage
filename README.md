# Incident Triage

Audit ve SSH olaylarını kanıtlarıyla inceleme.

![Çalışan uygulama ekranı](screenshot.jpg)

Normalize audit, journalctl SSH veya Wazuh JSON girdilerinde başarısız giriş sonrası başarı, yüksek hacimli export, yetkisiz rol değişimi ve parola püskürtme tespiti. Rapor kanıt kimliklerini ve zaman çizelgesini içerir.

## Başlatma

Python 3.9+ ve standart kitaplık yeterli. Web arayüzü için terminalde aşağıdaki komutu çalıştırın ve yazdırılan loopback adresini açın.

```sh
python3 web.py --port 8813
```

Analiz arayüzü `python3 web.py --port 8812` ile de açılır. “Örnek veriyi yükle” ardından “İncele” düğmesiyle baştan sona çalışır. JSON dosyası yüklenebilir; rapor JSON olarak indirilebilir veya yazdırılabilir. Web arayüzü sınırı 2 MB'dır.

## Doğrulama

```sh
python3 -m unittest discover -v
python3 replay.py
```

Bu sürümde 7 otomatik test geçti. Tarayıcıda örnek girdi, analiz ve sonuç görüntüleme akışı doğrulandı. Testler yerel ortamda çalıştırıldı; uzaktaki CI sonucu ayrıca Actions sekmesinde görülmelidir.

## Kullanım örnekleri ve sonuçlar

`python3 replay.py` dört tespit senaryosu ve normal yönetici/küçük export kontrollerini yeniden oynatır. Sabit sentetik veri kümesinde TP=4, FP=0, kaçırılan=0 elde edildi. Bu sayı üretim doğruluğu ölçümü değildir.

JSONL audit analizi için `python3 triage.py audit.jsonl`. Web girdisi `{"format":"audit","events":[...]}` biçimindedir. format `journal` veya `wazuh` olarak değiştirilebilir. Başka işletmedeki başarısız girişler aynı hesabın analizine eklenmez. Parola püskürtme kuralı aynı kaynak IP üzerindeki farklı hesapları ilişkilendirir.

## Güven sınırı

Eşikler sabittir. NAT, eksik log ve rutin toplu işlemler analist incelemesi gerektirir. Wazuh sunucusu kurulmadı; dışa aktarılan JSON kayıtları içe alınır. Eşit zamanlı olaylarda giriş sırası korunur.

## Geliştirme notu

Aralık 2026'da portföy için geliştirildi. Örnekler sentetiktir. MIT lisansı bu bağımsız çalışma koduna uygulanır.
