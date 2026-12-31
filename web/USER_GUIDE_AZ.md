# NovusGate Veb Panel - İstifadəçi Təlimatı

## Giriş

Veb panel NovusGate serverinizi brauzerdən idarə edir: şəbəkələr, cihazlar, giriş qaydaları, limitlər, istifadəçilər və serverin özü. Panel azərbaycanca və ingiliscədir; dil seçimi yan menyudadır.

Demək olar ki, hər sahənin yanında **?** var. O, sahənin nə olduğunu, kimə lazım olduğunu və onu dəyişməyin nəyə səbəb olduğunu deyir.

Hər səhifənin başlığının yanında daha böyük **?** var, hər tab sırasının sağ ucunda isə açıq tab üçün biri. O, dörd hissəli pəncərə açır: **Nə üçündür**, **Nə edir**, **Qaydalar** və **Necə işlədilir**.

## Başlanğıc

### Paneli açmaq

Panel yalnız **Admin VPN** daxilində cavab verir:

1. `admin-vpn.conf` faylını WireGuard tətbiqinə import edin və qoşulun. Bu faylı NovusGate Center verir (**Credentials → Download admin-vpn.conf**).
2. `https://10.99.0.1:3007` ünvanını açın (quraşdırmada gateway ünvanını dəyişmisinizsə, öz ünvanınızı).
3. Özü imzalanmış sertifikat haqqında xəbərdarlığı qəbul edin.
4. Quraşdırmada verilən admin adı və parolu ilə daxil olun.

Giriş 24 saat etibarlıdır. 15 dəqiqədə 10 səhv paroldan sonra server ünvanınızdan gələn cəhdləri bir müddət rədd edir.

### İlk addımlar

1. Parolunuzu dəyişin: **Parametrlər → Hesabım → Parolu dəyiş**.
2. Cihazlara konfiq paylamazdan əvvəl **Parametrlər**-də **VPN ünvan hovuzunu** və **server ünvanını** seçin.
3. Şəbəkə, sonra ilk cihazı yaradın.
4. Ehtiyat nüsxə alın: **Parametrlər → Sistem → Ehtiyat nüsxələr → İndi ehtiyat nüsxə al**.

## Menyu

| Səhifə | Nə üçündür |
|--------|------------|
| **İcmal** | serverin vəziyyəti (CPU, yaddaş, disk, işləmə müddəti), şəbəkələr, müddəti bitən cihazlar |
| **Şəbəkələr** | VPN şəbəkələri və hər birinin öz səhifəsi |
| **Cihazlar** | bir şəbəkənin cihazları; şəbəkə səhifənin yuxarısında seçilir |
| **Qruplar** | qaydalar və limitlər üçün qruplaşdırılmış cihazlar |
| **Topologiya** | şəbəkələr və cihazlar şəkil kimi |
| **Firewall** | serverin qorunması, şəbəkələr arası giriş, limitlər |
| **Fail2Ban** | ban edilmiş ünvanlar |
| **Audit jurnalı** | paneldə kim nə edib |
| **Server** | servislər, kernel parametrləri, yeniləmələr, yenidən başlatma (yalnız admin) |
| **Parametrlər** | parol, sessiyalar, istifadəçilər, rollar, ehtiyat nüsxələr, bildirişlər, VPN parametrləri |

Menyu qruplara bölünüb: **İcmal**, sonra **VPN** (Şəbəkələr, Cihazlar, Qruplar, Topologiya), **Təhlükəsizlik** (Firewall, Fail2Ban) və **Sistem** (Server, Audit jurnalı, Parametrlər). Yalnız rolunuzun icazə verdiyi səhifələri görürsünüz.

Səhifədə açdığınız tab ünvanda saxlanır (`?tab=…`): səhifəni yeniləyəndə həmin tabda qalırsınız və keçidi başqasına göndərə bilərsiniz.

## Şəbəkələr

Şəbəkələr bir-birindən ayrıdır: qayda icazə verməyənə qədər bir şəbəkənin cihazları başqasına çata bilmir.

**Yaratmaq:** **Şəbəkələr → Şəbəkə yarat**, adı yazın. Ünvan aralığı boş qala bilər; onda server hovuzdakı növbəti boş `/24`-ü götürür. Özünüz yazdığınız aralıq hovuzun daxilində olmalıdır.

İlk şəbəkə, **Admin VPN** (`wg0`), panelə aparır. Onun cihaz konfiqlərini yalnız administratorlara verin. Bu şəbəkəni silmək olmaz.

**Şəbəkə kartı** şəbəkənin interfeysinin işləyib-işləmədiyini göstərir:

| Vəziyyət | Mənası |
|----------|--------|
| İşləyir | cihazlar qoşula bilər |
| Dayanıb | cihazlar qoşula bilmir; səbəb göstərilir, **Yenidən qaldır** təkrar cəhd edir |
| Naməlum | server bu barədə cavab verməyib |

**Şəbəkə səhifəsində** (şəbəkəni basın) beş tab var:

| Tab | Məzmun |
|-----|--------|
| Xülasə | ünvanlar, port, DNS, tunel rejimi, ən çox trafik işlədən cihazlar |
| Cihazlar | hər cihazın vəziyyəti, son görünməsi, trafiki, qrupları və limitləri |
| Giriş və qaydalar | hansı şəbəkələrə çatır və ona hansılar çatır |
| Qruplar və limitlər | cihazlarını əhatə edən qruplar və limit profilləri |
| Topologiya | bu şəbəkənin şəkli |

"Diqqət tələb edir" köhnəlmiş konfiqləri, 7 gün ərzində müddəti bitəcək və artıq bitmiş cihazları sayır.

### Tunel rejimi

| Rejim | Serverdən nə keçir |
|-------|--------------------|
| **VPN (split)** | yalnız VPN şəbəkələri; internet cihazın öz bağlantısında qalır |
| **Tam tunel** | bütün IPv4 trafiki; internetə çıxış server üzərindəndir |

Admin rejimi hər şəbəkə üçün **Dəyiş** düyməsi ilə seçir. Tək bir cihaz öz şəbəkəsindən fərqlənə bilər. Cihazlar yalnız konfiqi yenidən alandan sonra keçir; pəncərə hansı cihazlar olduğunu deyir.

### DNS

**Klient DNS serverləri** 3 ünvana qədər qəbul edir. Cihazlar serverdən soruşur, server isə sorğunu bu ünvanlara ötürür. Sonra onları dəyişəndə yeni konfiq lazım deyil.

## Cihazlar

### Cihaz əlavə etmək

1. **Cihazlar** səhifəsini açın, yuxarıdakı **Şəbəkə** sahəsində şəbəkəni seçin və **Cihaz yarat** basın. Şəbəkənin öz səhifəsində **Cihazlar → Cihaz yarat** eyni işi həmin şəbəkə üçün görür.
2. **Cihazın adını** və **müddəti** seçin: həmişəlik, 1 saat, 1 gün, 1 həftə və ya tarix.
3. **Yarat və konfiqurasiyanı yüklə** düyməsini basın. **Qoşul** pəncərəsi açılır.

### Qoşmaq

| Tab | Necə |
|-----|------|
| **Konfiqurasiya və QR** | telefonda WireGuard tətbiqi ilə QR kodu skan edin və ya `.conf` faylını yükləyin |
| **Windows**, **macOS** | WireGuard-ı quraşdırın, **Import tunnel(s) from file**, sonra **Activate** |
| **Linux** | **Quraşdırma skriptini yarat** və onu cihazda root kimi icra edin, ya da əl ilə quraşdırın. Skript bir dəfə, 15 dəqiqə ərzində işləyir. Əvvəlcə serverə baxır: serverdə artıq VPN bağlantısı varsa (`--replace` onu əvəz edir, nüsxəsini saxlayır) və ya VPN serverin öz şəbəkəsinin ünvanlarını götürəcəksə (`--ignore-routes` yenə də qoşur), heç nəyi dəyişmədən dayanır |
| **Docker** | bütün serveri yox, bir konteyneri VPN-ə qoşur: [Bir Docker konteyneri](#bir-docker-konteyneri) bölməsinə baxın |

Konfiqdə cihazın özəl açarı var. Fayl kimdədirsə, həmin cihaz kimi qoşula bilər. Hər cihaz üçün ayrıca konfiq işlədin.

### Bir Docker konteyneri

Bir tətbiq (verilənlər bazası, Redis, daxili səhifə) VPN-də olmalıdırsa, serveri isə yox, **Docker** tabını işlədin. Tətbiq cihazın VPN ünvanını alır, digər cihazlarınız ona həmin ünvanda, özünün dinlədiyi portda çatır; internetə heç nə açılmır.

1. Konteyner üçün cihaz yaradın, məsələn `redis`, və onun **Qoşul** pəncərəsində **Docker** tabını açın.
2. Tətbiqin indi necə işlədiyini seçin:

| Tətbiqiniz | Tab nə verir |
|------------|--------------|
| **Yenidir** | serverin terminalına yapışdırılan mətn. VPN konfiqi və `docker-compose.yml` olan qovluq yaradır, hər iki konteyneri işə salır. Əvvəlcə Docker image-ini yazın; tətbiqə lazım olan environment və volumes hissələrini həmin fayla əlavə edin. Qovluq artıq varsa, heç nə dəyişmir |
| **Artıq docker-compose.yml faylı var** | VPN konfiqini faylınızın yanında saxlayan mətn və faylınıza əlavə olunacaq sətirlər |
| **Artıq VPN-dədir: yalnız konfiqi yenilə** | VPN konfiqini əvəz edən və hər iki konteyneri yenidən başladan mətn: **Yeni açar**dan sonra və ya paneldə **Konfiq köhnədir** nişanı çıxanda. Köhnə konfiq `wg0.conf.old` adı ilə qalır |

- Server yenidən başlayanda hər iki konteyner özü qayıdır. Özünüz yenidən başladanda ikisini birlikdə başladın: `docker compose restart`. Yalnız VPN konteyneri yenidən başlasa, tətbiq şəbəkəsiz qalır.
- Portu serverdə də açmaq üçün `ports:` sətrini tətbiqin yox, `vpn`-in altında yazın. Docker onu internetə də açır. Cihaz bütün trafikini VPN-dən göndərirsə (tam tunel), belə port yalnız serverin özündən cavab verir.
- Eyni `docker-compose.yml` faylındakı digər konteynerlər tətbiqə `vpn` adı ilə çatır.
- Docker Compose 2.17 və ya yenisi lazımdır (`docker compose version`).

Bütün server VPN-dədir (Linux tabı)? Onda bu lazım deyil: konteynerlərin açdığı portlara serverin VPN ünvanı ilə çatılır. NovusGate-in öz serverindəki konteynerlər VPN qaydası ilə açılır, [Şəbəkələr arası](#şəbəkələr-arası) bölməsinə baxın.

### Vəziyyət

| Vəziyyət | Mənası |
|----------|--------|
| Onlayn | qoşulub |
| Oflayn | hazırda qoşulu deyil |
| Gözləyir | yaradılıb, heç vaxt qoşulmayıb |
| Müddəti bitib | giriş müddəti qurtarıb; server onu daha qəbul etmir |

### Cihaz səhifəsi

Cihazı basanda onun şəbəkəsini, trafik tarixçəsini (24 saat, 7 və ya 30 gün), kvotanı, limitləri və bu əməliyyatları görürsünüz:

| Əməliyyat | Məqsəd |
|-----------|--------|
| Cihazı redaktə et | ad, müddət, istəyə bağlı sistem məlumatı. Müddəti bitmiş cihaz uzadılandan sonra yenidən işləyir |
| Konfiqi yüklə, QR kod, Linux skripti | cihazı yenidən qoşmaq |
| Bağlantını bərpa et | itmiş bağlantıları serverə qaytarır |
| Sil | cihazı silir; o dərhal ayrılır |
| Yeni açar | konfiq sızanda. Köhnə konfiq dərhal dayanır; yenisini yükləyin. Qoşulduğunuz cihazın özündə işləmir |

### Cihaza konfiq nə vaxt yenidən lazımdır

Belə cihazları **Konfiq köhnədir** nişanı göstərir. O, ünvan hovuzu, server ünvanı, tunel rejimi və ya DNS-in istifadəsi dəyişəndə çıxır. Yeni şəbəkələr və qaydalar adətən yeni konfiq tələb etmir; istisna hovuzdan kənar ünvan aralığı üçün yazılan qaydadır.

## Qruplar

Qrup istənilən şəbəkədən cihazları birləşdirir. Onu VPN qaydalarında və limit profillərində işlədin ki, qaydaları yox, üzvləri dəyişəsiniz. Qaydada işlənən qrupu silmək olmaz.

## Firewall

### Şəbəkələr arası

**VPN qaydası** beş sual verir:

1. **Kim?** Əlaqəni başladan: şəbəkə, bir cihaz, qrup, bu serverdəki konteynerlər, IP ünvanı və ya hər kəs.
2. **Kimə?**
3. **Nəyə?** Hər şeyə və ya yalnız müəyyən xidmətlərə (veb, SSH, uzaq masaüstü, fayl paylaşımı, ping və ya öz portunuz).
4. **İstiqamət:** bir tərəfli (qarşı tərəf yalnız cavab verir) və ya qarşılıqlı.
5. **Qərar:** İcazə ver, Blokla (səssiz) və ya Rədd et (göndərənə bildirilir).

Forma qaydanı bir sadə cümlə ilə təkrarlayır. Qaydalar dərhal işləyir; cihazlarda heç nə etmək lazım deyil. Qaydaların sırası vacibdir, onu **Ətraflı** bölməsində təyin edirsiniz.

**Kim kimi görür?** iki şəbəkə, cihaz və ya qrup üçün hər iki istiqamətdə cavab verir və qərarı verən qaydanın adını deyir. **Şəbəkə siyasətləri** eyni şeyi bütün şəbəkələr üçün cədvəldə göstərir.

**Bu serverdəki konteynerlər** NovusGate-in işlədiyi serverdəki Docker konteynerləridir. Belə qayda ilə cihazlarınız oradakı tətbiqdən VPN ilə istifadə edir; onlara yeni konfiq lazım deyil:

- Cihazlar yalnız Docker-in açdığı portlara çatır. `ports: "9300:8000"` üçün ünvan serverin VPN ünvanı və 9300 portudur, qaydadakı port da 9300-dür.
- Docker açdığı portu internetə də açır. Portu yalnız VPN-də saxlamaq üçün onu VPN ünvanında açın (`ports: "100.64.0.1:9300:8000"`) və serverdə bunu bir dəfə icra edin, yoxsa yenidən başlatmadan sonra konteyner sönülü qala bilər, çünki Docker VPN-dən əvvəl qalxa bilər:
  ```bash
  echo "net.ipv4.ip_nonlocal_bind = 1" | sudo tee /etc/sysctl.d/90-vpn-ports.conf
  sudo sysctl --system
  ```
- Əlaqəni konteyner başladanda cihaz onu serverin VPN ünvanından gələn kimi görür.
- nftables ilə bu konteynerlər qayda açmayana qədər bağlıdır. Köhnə iptables mühərriki ilə isə bütün VPN cihazlarına açıqdır və yalnız bloklama nəyisə dəyişir.
- **Başqa** serverdəki konteyner üçün qaydanı həmin server üçün, **Bir cihaz** kimi yazın.

### Server qorunması

Serverin özünə kimin çata biləcəyi: host qaydaları, açıq portlar və bloklanmış ünvanlar; düymələr **Port aç**, **IP-ni blokla** və **IP-yə icazə ver**. Qorunan portları (SSH, WireGuard, panel və API) burada bağlamaq olmur ki, özünüzü kənarda qoymayasınız. Dəyişiklikləri admin edir.

### Limitlər

Limit profili yükləmə və göndərmə sürətini, açıq bağlantı sayını, icazə verilən vaxtları və aylıq trafik kvotasını (sonra bloklama və ya yavaşlatma) təyin edir. Onu cihazlara və ya qruplara bağlayın. Hər cihaz limitləri ayrıca alır; onlar bölüşdürülmür.

### Təkmil

Servislər və port yönləndirmə, **Canlı** (sayğaclar, rədd edilən ünvanlar), bərpa imkanı ilə **Tarixçə** və **Sistem qaydaları**.

> **Limitlər və Təkmil nftables mühərriki tələb edir.** Quraşdırmadan sonra server iptables işlədir. Orada limit profilləri yaratmaq olar, amma onlar tətbiq edilmir. Tab adminin nftables-i necə açacağını izah edir.

nftables ilə dəyişiklik təsdiqlənməlidir: geri sayım bitməmiş **Dəyişikliyi təsdiqlə** basın, əks halda əvvəlki qaydalar qayıdır. Qayda öz bağlantınızı kəsərsə, bu sizi xilas edir. Təsdiq zolağı hər səhifənin yuxarısında görünür və bütün firewall dəyişiklikləri üçün eynidir, Server qorunmasındakı **Port aç**, **IP-ni blokla** və **IP-yə icazə ver** üçün də.

Server qorunmasındakı açıq portlar və ünvanlar ilə Təkmil tabındakı **Servislər** və **IP qaydaları** eyni siyahıdır; Təkmil formalarında bütün seçimlər var (port aralığı, mənbələr, interfeys, müddət).

## Fail2Ban

Serverə uğursuz SSH girişlərindən sonra ban edilmiş ünvanları göstərir. Ünvanı ban edə və ban-ı götürə, ağ siyahı saxlaya, ban parametrlərini dəyişə, tarixçəni və logu oxuya bilərsiniz. Dəyişiklikləri admin edir.

- **İcmal** **Qoruma yoxlaması** ilə başlayır: Fail2Ban-ın serveri qorumasına nəsə mane olanda bunu deyir (işləmir, SSH jail-i SSH-in dinlədiyindən başqa portda ban edir, serverdəki başqa Fail2Ban faylı ağ siyahınızı və ya dəyərlərinizi əvəz edir, «Təkrar hücum edənlər» işə düşə bilmir). Qırmızı sətir qorumada boşluqdur.
- **Parametrlər** serverdə yadda saxlanılır və yenidən başlamadan sonra qalır: uğursuz cəhdlər, onların sayıldığı müddət, ilk ban və **Hər dəfə daha uzun ban** (ünvanın hər növbəti ban-ı ən uzun ban-a qədər iki dəfə uzanır). Müddətlər saniyə və ya `10m`, `1h`, `1d`, `1w` kimi yazılır. Fail2Ban dəyişikliyi yükləməzdən əvvəl sınayır; rədd etdiyi dəyişiklik geri qaytarılır. Formanın altındakı cümlə dəyərlərin nə etdiyini deyir.
- **Təkrar hücum edənlər** (Parametrlər tabında) bir gün ərzində 3 dəfə ban edilmiş ünvanı bütün portlarda bir həftəlik ban edir. Əvvəldən aktivdir.
- **Ağ siyahı** bütün jail-lərə aiddir və o da yadda saxlanılır. Admin VPN şəbəkəsi əvvəldən siyahıdadır, yəni admin VPN üzərindən SSH-dən ban edilə bilməz.
- **IP ban et** serverin öz ünvanını, admin VPN şəbəkəsini və qoşulduğunuz ünvanı rədd edir.
- Ünvanı əl ilə ban-dan çıxarmaq Fail2Ban-a onun əvvəlki ban-larını unutdurur: növbəti ban-ı yenə ilk ban olur.

## Audit Jurnalı

Hər dəyişiklik və hər giriş cəhdi vaxtı, istifadəçisi və ünvanı ilə. Qeydlər 180 gün saxlanılır.

İki addımlı girişdə düzgün parolun öz qeydi var: **Kod istənildi**. Ardınca uğurlu giriş yoxdursa, parolu başqası da bilə bilər: onu dəyişin.

## Server (admin)

| Tab | Məzmun |
|-----|--------|
| Servislər | Docker, Fail2Ban və VPN interfeyslərinin vəziyyəti və yenidən başladılması |
| Şəbəkə | interfeyslər və marşrutlar, yalnız baxış |
| Kernel | seçilmiş kernel parametrləri; **Dəyişikliyi saxla** basmasanız, dəyişiklik geri qaytarılır |
| Sistem | host adı, saat qurşağı, saat, paket yeniləmələri, yenidən başlatma |

Hər dəyişiklik parolunuzu yenidən istəyir; təsdiq 5 dəqiqə qüvvədədir. Yenidən başlatma server qayıdana qədər bütün cihazları ayırır.

## Parametrlər

Üç tab: **Hesabım** (parol, sessiyalar), **İstifadəçilər və rollar** və **Sistem** (ünvan hovuzu, server ünvanı, ehtiyat nüsxələr, bildirişlər). Son ikisi admin üçündür. Parol ən azı 8 simvol olmalıdır.

### İstifadəçilər və rollar (admin)

**İstifadəçilər → İstifadəçi əlavə et**: ad, parol və rol.

| Rol | Nə edə bilər |
|-----|--------------|
| **Admin** | hər şey |
| **Operator** | şəbəkələr, cihazlar, qruplar, VPN qaydaları və limitlər; istifadəçilər, ehtiyat nüsxələr və host firewall dəyişiklikləri yox |
| **İzləyici** | yalnız baxmaq və öz parolunu dəyişmək |

Sonuncu admini silmək və ya rolunu azaltmaq olmaz. Panel `admin` adlı istifadəçini də silmir.

**Rollar → Yeni rol** öz rolunuzu yaradır. Hər bölmə üçün **Gizli**, **Baxa bilər** və ya **Dəyişə bilər** seçin, sonra harada işlədiyini:

- **Bütün şəbəkələr**
- **Yalnız seçilmiş şəbəkələr**
- **Yalnız istifadəçinin yaratdığı şəbəkələr**, maksimum sayla. İstifadəçi başqalarının heç birini görmür.

Bəzi işlər həmişə adminindir: Server səhifəsi, istifadəçilər və rollar, ehtiyat nüsxələr, tunel rejimi və host firewall dəyişiklikləri.

### VPN ünvan hovuzu və server ünvanı (admin)

- **VPN ünvan hovuzu** (yeni quraşdırmalar: `100.64.0.0/10`, köhnələr: `10.0.0.0/8`): hər cihaz konfiqinin yönləndirdiyi blok. Şəbəkələr onun daxilində yaradılır. Cihaz əlavə etməzdən əvvəl seçin. Dəyişəndən sonra cihazlardakı konfiqlər əvvəlki şəbəkələr üçün işləməyə davam edir; yeni hovuzda yaradılan şəbəkəyə yalnız yenidən yüklənmiş konfiqlə çatmaq olur.
  - **Buludda olan serverlər** (Azure, AWS, Google Cloud): onların öz özəl şəbəkəsi çox vaxt 10.x-dir. Hovuz da 10.x olanda belə server VPN-ə qoşulan kimi öz şəbəkəsinin qalan hissəsini itirir. Hovuzu `100.64.0.0/10` edin və həmin serverlərdə quraşdırma skriptini bir dəfə də işə salın.
- **Server ünvanı (domen)**: konfiqlər serverə bu adla çatır, məsələn, `vpn.example.com`. Server yeni IP ünvanına köçəndə yalnız DNS qeydini dəyişin.

### Ehtiyat nüsxələr (admin)

**İndi ehtiyat nüsxə al** bazanı və WireGuard konfiqlərini saxlayır. Nüsxə yalnız siz istəyəndə alınır. Onu yükləyin və başqa yerdə saxlayın. Serverdəki `.env` faylı nüsxəyə daxil deyil: onu da ayrıca saxlayın, çünki cihazların saxlanılan açarlarını açan açar oradadır. Bərpa serverdə əl ilə edilir, [server təlimatına](../server/USER_GUIDE_AZ.md) baxın.

### Bildirişlər (admin)

**Parametrlər → Sistem → Bildirişlər** bölməsindədir. Kanalı açın, doldurun, işarələyin və **Yadda saxla** basın. **Test mesajı göndər** onu yoxlayır; alınmasa, səbəb kanalın altında yazılır. Eyni anda bir neçə kanal açıq ola bilər.

- **Telegram**: @BotFather ilə yaratdığınız botun tokeni və chat ID.
- **Email**: poçt serveriniz, portu və şifrələməsi (587 STARTTLS ilə və ya 465 TLS ilə), giriş, göndərən və ən çoxu 10 alıcı. Gmail və Yahoo üçün tətbiq parolu lazımdır.
- **Webhook**: Slack, Discord və ya Mattermost-un verdiyi ünvan, yaxud öz proqramınız (JSON). İmza sirri ilə proqramınız mesajın əsl olduğunu yoxlaya bilir: `X-NovusGate-Signature` — `sha256=` və `<X-NovusGate-Timestamp>.<body>` mətninin HMAC-SHA256-sı.

Sonra nəyin bildiriləcəyini seçin:

- **Cihazlar və təhlükəsizlik**: cihaz oflayn olur və ya qayıdır, müddət bitir, kvotanın 80%-i və ya hamısı işlənir, Fail2Ban ünvanı ban edir, firewall dəyişir.
- **Serverin özü**: şəbəkənin WireGuard-ı dayanır və özü yenidən başlamır, veb panel 3 dəqiqə cavab vermir, disk dolur, yaddaş 5 dəqiqə, CPU 10 dəqiqə yüksək qalır (hədləri siz qoyursunuz), yeniləmə yenidən başlatma gözləyir, təhlükəsizlik yeniləmələri 2 gündür quraşdırılmır. Hər problem bir dəfə, davam edirsə bir gündən sonra (yeniləmə və yenidən başlatma: bir həftədən sonra) yenə bildirilir. WireGuard, veb panel, disk, yaddaş və CPU düzələndə də mesaj gəlir.

Sönmüş server heç nə göndərə bilmir. Bunun üçün həmin kartda **Server və ya VPN tam dayananda** bölməsini qurun:

1. Kənar xidmətdə yoxlama yaradın: [Healthchecks.io](https://healthchecks.io) (period 1 dəqiqə, grace time 5 dəqiqə) və ya başqa serverdəki öz Uptime Kuma-nızda "Push" tipli monitor (heartbeat interval 300 saniyə).
2. Onun verdiyi ünvanı sahəyə köçürün, **Hər dəqiqə "işləyirəm" siqnalı göndər** açarını qoşun və yadda saxlayın. **İndi siqnal göndər** düyməsi ünvanı yoxlayır.
3. Sizə necə xəbər verəcəyini həmin xidmətdə seçin: email, Telegram, telefon.

Bundan sonra server həmin ünvana dəqiqədə bir dəfə müraciət edir, müraciətlər kəsiləndə xidmət sizə xəbər verir. Heç bir şəbəkənin WireGuard-ı işləməyəndə də müraciətlər kəsilir; bir neçə şəbəkədən yalnız biri dayanıbsa, bunun əvəzinə yuxarıdakı mesaj gəlir. Açarı bağlamazdan və ya serveri qəsdən söndürməzdən əvvəl oradakı yoxlamanı dayandırın.

### İki addımlı giriş

**Parametrlər → Hesabım** bölməsindədir. Paroldan sonra panel telefonunuzdakı authenticator proqramından kod soruşur (Google Authenticator, Microsoft Authenticator, Authy və başqaları).

1. **Aç** basın və parolunuzu yazın.
2. QR kodu proqramla skan edin (və ya açarı əl ilə yazın).
3. Proqramın göstərdiyi altı rəqəmi yazıb **Aç** basın.
4. On **ehtiyat kodunu** saxlayın. Hər biri kodun yerinə bir dəfə işləyir: telefon itəndə. Onlar yalnız bir dəfə göstərilir.

Növbəti girişdə panel paroldan sonra kodu soruşur. Kod bir dəfə işləyir və hər 30 saniyədən bir dəyişir; beş yanlış koddan sonra 15 dəqiqə gözləyirsiniz. Söndürmək üçün parol və kod lazımdır.

Adminlər: **İstifadəçilər və rollar** kimdə açıq olduğunu göstərir, qalxan düyməsi telefonunu və kodlarını itirən üçün onu söndürür. **Sistem → Giriş təhlükəsizliyi** onu bütün istifadəçilərdən tələb edə bilir; onda qurmayan istifadəçi açılana qədər yalnız qurulmanı görür.

### Aktiv sessiyalar

Hələ etibarlı olan bütün girişlər. **Sessiyanı bitir** həmin brauzeri çıxarır.

## Görünüş və Telefon

Panel sisteminizin və ya brauzerinizin işıqlı və ya qaranlıq rejiminə uyğunlaşır. Telefonda menyunu **☰** ilə açın. `Esc` pəncərəni bağlayır.

## Problemlərin Həlli

| Problem | Nə etməli |
|---------|-----------|
| Panel açılmır | Admin VPN-ə qoşulun; ictimai IP-ni yox, `https://10.99.0.1:3007` ünvanını açın |
| Yan menyuda "Təhlükəsiz olmayan bağlantı" | paneli ictimai ünvanla açmısınız; Admin VPN işlədin |
| Parol düzgündür, amma giriş rədd edilir | cəhdlər çox olub: 15 dəqiqə gözləyin |
| Şəbəkənin heç bir cihazı qoşulmur | şəbəkə kartında vəziyyətə baxın və provayderin firewall-unda onun UDP portuna icazə verin (51820-dən başlayaraq) |
| Bir cihaz qoşulmur | müddətinin bitmədiyini və konfiqinin köhnə olmadığını yoxlayın; ona təzə konfiq verin |
| Qoşulub, amma başqa şəbəkə cavab vermir | **Firewall → Şəbəkələr arası → Kim kimi görür?** bölməsinə baxın |
| Qoşulub, amma internet yoxdur | cihaz tam tuneldədir: şəbəkənin DNS serverlərini və tunel rejimini yoxlayın |
| "nftables mühərriki tələb olunur" | server iptables işlədir; **Firewall → Limitlər** bölməsinə baxın |

## Təhlükəsizlik Siyahısı

1. İlk admin parolunu dəyişin.
2. Hər kəsə öz istifadəçisini və kifayət edən ən kiçik rolu verin.
3. Admin VPN konfiqlərini yalnız administratorlara verin.
4. Qonaqlar və müvəqqəti cihazlar üçün müddət təyin edin.
5. Telefon itəndə və ya fayl sızanda **Yeni açar** işlədin və ya cihazı silin.
6. Audit jurnalına və aktiv sessiyalara vaxtaşırı baxın.

## Dəstək

- **Developer:** [Ali Zeynalli](https://github.com/Ali7Zeynalli)
- **Quraşdırma və yeniləmə:** [NovusGate Center təlimatı](../NovusGate%20Center/USER_GUIDE_AZ.md)
- **Texniki detallar:** [DEVELOPER_GUIDE_AZ.md](DEVELOPER_GUIDE_AZ.md)
