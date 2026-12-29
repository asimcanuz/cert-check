# cert-check

Bir sitenin sertifika zincirine Android ve iOS sürümlerinin güvenip güvenmediğini kontrol eder.
URL'yi verirsiniz; script sunucunun gönderdiği sertifikaları alır ve her sürümün kök listesiyle doğrular.

## Gerekenler

- Windows: PowerShell 5.1 veya 7 ve Git for Windows (`openssl` onunla gelir)
- macOS ve Linux: sistemdeki `openssl` yeterlidir, PowerShell gerekmez
- Kök listelerini güncellemek için: Python 3 ve git

## Kullanım

```powershell
.\cert-check.ps1 https://example.com            # Android ve iOS
.\cert-check.ps1 https://example.com android    # sadece Android
.\cert-check.ps1 https://example.com ios        # sadece iOS

.\cert-check.ps1 https://example.com -Android 9,13
.\cert-check.ps1 https://example.com -iOS 15,17
```

Sertifikayı sunucuya yüklemeden önce dosyadan denemek için:

```powershell
.\cert-check.ps1 https://example.com -Certificate .\fullchain.pem
```

Dosyada yalnızca ara ve kök sertifikalar varsa sunucu sertifikası siteden alınır.

macOS ve Linux'ta aynı kontroller:

```sh
sh cert-check.sh https://example.com ios
sh cert-check.sh https://example.com --android 9,13
sh cert-check.sh https://example.com --certificate fullchain.pem
```

## Sonuçlar

| Çıktı                                    | Anlamı                                                                                 |
| ---------------------------------------- | -------------------------------------------------------------------------------------- |
| `OK`                                     | Bu sürüm zincire güveniyor. Yanında ulaşılan kök yazar.                                |
| `unable to get local issuer certificate` | Zincir eksik veya kök bu sürümde yok.                                                  |
| `hostname mismatch`                      | Sertifika bu adrese ait değil.                                                         |
| `certificate has expired`                | Zincirdeki bir sertifikanın süresi dolmuş.                                             |
| `iOS rules`                              | Apple'ın sunucu sertifikası kuralları (anahtar, imza, alan adı, kullanım amacı, süre). |
| `iOS latest`                             | Apple'ın en yeni kök listesi; iOS 18 ve üstü için geçerli.                             |

Çıkış kodu: `0` hepsi güveniyor, `1` en az biri başarısız, `2` kontrol yapılamadı.

## Kök listelerini güncelleme

Listeler `roots` klasöründedir. Yalnızca yeni bir Android veya iOS sürümü çıktığında gerekir:

```powershell
python update-android-roots.py
python update-ios-roots.py
```

- Yeni Android sürümleri otomatik bulunur.
- Apple yeni bir liste yayımlarsa önce `update-ios-roots.py` içindeki `latest` sayfa numarasını değiştirin.
  Güncel sayfa: <https://support.apple.com/en-us/103272>

## Sınırlar

- Uygulamadaki certificate pinning ayarlarını görmez.
- Android 14 ve üstü, Google Play sistem güncellemesiyle listede olmayan yeni kökler almış olabilir.
- iOS eksik bir ara sertifikayı bazen kendisi indirebilir; script bunu hesaba katmaz.
