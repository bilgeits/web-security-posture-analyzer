import type { ElementHandle, Page } from "playwright";
import type { Finding, PageCheck, PageContext, ScanOptions } from "../types.js";
import { findingFactory, sample } from "./helpers.js";

/**
 * Form kontrolü iki modda çalışır:
 *
 *  dry-run (VARSAYILAN): Form hiç gönderilmez. Yapı, etiketleme, validasyon
 *    niteliği ve güvenlik kontrol edilir. Müşterinin CRM'ine test kaydı düşmez.
 *
 *  live (submitForms: true): Boş form gönderilerek client-side validasyonun
 *    gerçekten çalışıp çalışmadığı test edilir. Boş gönderim geçerli bir kayıt
 *    üretmeyeceği için hâlâ görece güvenli — ama yine de açık izin gerektirir.
 *
 * Formlara asla gerçekçi test verisi doldurup göndermiyoruz.
 */
export const formsCheck: PageCheck = {
  id: "forms",
  category: "forms",

  async run(ctx: PageContext, opts: ScanOptions): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("forms", ctx.url);
    const forms = await ctx.page.$$("form").catch(() => []);

    for (const [i, form] of forms.entries()) {
      const selector = `form:nth-of-type(${i + 1})`;
      const meta = await describeForm(form);

      // Arama kutuları ve newsletter formları çoğu kuralın dışında
      const isSearch = meta.role === "search" || /search|arama|ara/i.test(meta.identifier);

      /* --- 1) Güvenlik --- */
      if (meta.action.startsWith("http://")) {
        out.push(
          add("insecure_form_action", "blocker", { action: meta.action, selector }, { selector }),
        );
      }
      if (meta.method === "get" && meta.hasPassword) {
        out.push(
          add(
            "password_over_get",
            "blocker",
            { note: "Şifre alanı GET ile gönderiliyor — parola tarayıcı geçmişine ve sunucu loglarına yazılır" },
            { selector },
          ),
        );
      }
      if (meta.hasPassword && !ctx.url.startsWith("https://")) {
        out.push(add("password_form_without_https", "blocker", { pageUrl: ctx.url }, { selector }));
      }

      /* --- 2) Erişilebilir etiketleme --- */
      if (meta.unlabeled.length > 0 && !isSearch) {
        out.push(
          add(
            "input_without_label",
            "major",
            {
              count: meta.unlabeled.length,
              fields: sample(meta.unlabeled, 6),
              note: "Etiketsiz alan hem ekran okuyucuda okunmaz hem de otomatik doldurma çalışmaz",
            },
            { selector },
          ),
        );
      }

      /* --- 3) Otomatik doldurma ipuçları (dönüşüm oranını doğrudan etkiler) --- */
      if (meta.missingAutocomplete.length > 0) {
        out.push(
          add(
            "missing_autocomplete",
            "minor",
            {
              fields: sample(meta.missingAutocomplete, 6),
              note: "autocomplete niteliği yok — mobilde kullanıcı her alanı elle yazmak zorunda",
            },
            { selector },
          ),
        );
      }

      /* --- 4) Yanlış input tipi (mobil klavye) --- */
      if (meta.wrongInputTypes.length > 0) {
        out.push(
          add(
            "wrong_input_type",
            "minor",
            {
              fields: sample(meta.wrongInputTypes, 6),
              note: "E-posta/telefon alanı type=text — mobilde yanlış klavye açılır",
            },
            { selector },
          ),
        );
      }

      /* --- 5) Gönder butonu --- */
      if (!meta.hasSubmit) {
        out.push(
          add("no_submit_button", "critical", { note: "Formda gönder butonu bulunamadı" }, { selector }),
        );
      }

      /* --- 6) Validasyon niteliği hiç yok mu --- */
      if (!isSearch && meta.fieldCount > 1 && meta.requiredCount === 0 && !meta.hasNoValidate) {
        out.push(
          add(
            "no_required_fields",
            "major",
            {
              fieldCount: meta.fieldCount,
              note: "Hiçbir alan zorunlu işaretlenmemiş — boş form gönderilebilir",
            },
            { selector },
          ),
        );
      }

      /* --- 7) Spam koruması --- */
      if (!isSearch && meta.fieldCount >= 3 && !meta.hasSpamProtection) {
        out.push(
          add(
            "no_spam_protection",
            "minor",
            {
              note: "İletişim formunda captcha veya honeypot yok — spam kayıt riski",
            },
            { selector },
          ),
        );
      }

      /* --- 8) KVKK onay kutusu (TR pazarı için kritik) --- */
      if (!isSearch && meta.collectsPersonalData && !meta.hasConsentCheckbox) {
        out.push(
          add(
            "missing_kvkk_consent",
            "critical",
            {
              collectedFields: sample(meta.personalDataFields, 5),
              note: "Kişisel veri toplayan formda açık rıza onay kutusu yok (KVKK md. 5)",
            },
            { selector },
          ),
        );
      }

      /* --- 9) Canlı validasyon testi (yalnızca izin verilmişse) --- */
      if (opts.submitForms && meta.hasSubmit && !isSearch) {
        const result = await testEmptySubmit(ctx.page, form);
        if (result === "submitted_without_validation") {
          out.push(
            add(
              "no_client_validation",
              "major",
              { note: "Boş form gönderilebiliyor, kullanıcıya hiçbir uyarı gösterilmiyor" },
              { selector },
            ),
          );
        }
      }
    }

    if (forms.length === 0) {
      // Bulgu değil ama iletişim sayfasında form yoksa dikkat çeker
      const looksLikeContact = /iletisim|iletişim|contact|bize-ulasin/i.test(ctx.url);
      if (looksLikeContact) {
        out.push(
          add("contact_page_without_form", "major", {
            note: "İletişim sayfası gibi görünüyor ama üzerinde form yok",
          }),
        );
      }
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */

interface FormMeta {
  action: string;
  method: string;
  role: string;
  identifier: string;
  hasPassword: boolean;
  hasSubmit: boolean;
  hasNoValidate: boolean;
  hasSpamProtection: boolean;
  hasConsentCheckbox: boolean;
  collectsPersonalData: boolean;
  personalDataFields: string[];
  fieldCount: number;
  requiredCount: number;
  unlabeled: string[];
  missingAutocomplete: string[];
  wrongInputTypes: Array<{ name: string; currentType: string; expected: string }>;
}

async function describeForm(form: ElementHandle<SVGElement | HTMLElement>): Promise<FormMeta> {
  return form.evaluate((el) => {
    const f = el as HTMLFormElement;
    const fields = Array.from(
      f.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(
        "input:not([type=hidden]), textarea, select",
      ),
    );

    const labelFor = (input: Element): boolean => {
      const id = input.getAttribute("id");
      if (id && f.ownerDocument.querySelector(`label[for="${CSS.escape(id)}"]`)) return true;
      if (input.getAttribute("aria-label")) return true;
      if (input.getAttribute("aria-labelledby")) return true;
      if (input.closest("label")) return true;
      // placeholder etiket yerine geçmez ama tek başına bulgu üretmemek için
      // burada saymıyoruz — ayrı kural olarak raporlanabilir
      return false;
    };

    const nameOf = (input: Element) =>
      input.getAttribute("name") || input.getAttribute("id") || input.getAttribute("placeholder") || "(isimsiz)";

    const personalPattern = /mail|e-?posta|phone|tel|telefon|name|ad|isim|soyad|surname|address|adres|tc|kimlik|birth|dogum/i;
    const personalDataFields = fields
      .filter((i) => personalPattern.test(nameOf(i) + " " + (i.getAttribute("placeholder") ?? "")))
      .map(nameOf);

    const consentCheckbox = Array.from(f.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')).some((cb) => {
      const context =
        (cb.closest("label")?.textContent ?? "") +
        " " +
        (cb.getAttribute("name") ?? "") +
        " " +
        (cb.parentElement?.textContent ?? "");
      return /kvkk|aydınlat|aydinlat|rıza|riza|onay|gizlilik|privacy|consent|kabul ediyorum/i.test(context);
    });

    const wrongInputTypes: Array<{ name: string; currentType: string; expected: string }> = [];
    for (const input of fields) {
      if (!(input instanceof HTMLInputElement)) continue;
      const hint = (nameOf(input) + " " + (input.getAttribute("placeholder") ?? "")).toLowerCase();
      if (input.type === "text") {
        if (/mail|e-?posta/.test(hint)) wrongInputTypes.push({ name: nameOf(input), currentType: "text", expected: "email" });
        else if (/phone|tel|telefon|gsm/.test(hint))
          wrongInputTypes.push({ name: nameOf(input), currentType: "text", expected: "tel" });
        else if (/url|website|web sitesi/.test(hint))
          wrongInputTypes.push({ name: nameOf(input), currentType: "text", expected: "url" });
      }
    }

    const autocompleteExpected = fields.filter((i) => {
      if (i.getAttribute("autocomplete")) return false;
      const hint = nameOf(i).toLowerCase();
      return /mail|phone|tel|name|ad|address|adres|city|sehir|zip|posta kodu/.test(hint);
    });

    return {
      action: f.getAttribute("action") ?? "",
      method: (f.getAttribute("method") ?? "get").toLowerCase(),
      role: f.getAttribute("role") ?? "",
      identifier: `${f.id} ${f.className} ${f.getAttribute("name") ?? ""}`,
      hasPassword: !!f.querySelector('input[type="password"]'),
      hasSubmit: !!f.querySelector('button[type="submit"], input[type="submit"], button:not([type])'),
      hasNoValidate: f.hasAttribute("novalidate"),
      hasSpamProtection:
        !!f.querySelector('[class*="captcha"], [id*="captcha"], .g-recaptcha, .h-captcha, [data-sitekey]') ||
        !!f.querySelector('input[type="hidden"][name*="honeypot"], input[name*="hp_"], input[style*="display:none"]'),
      hasConsentCheckbox: consentCheckbox,
      collectsPersonalData: personalDataFields.length > 0,
      personalDataFields,
      fieldCount: fields.length,
      requiredCount: fields.filter((i) => i.hasAttribute("required") || i.getAttribute("aria-required") === "true")
        .length,
      unlabeled: fields.filter((i) => !labelFor(i)).map(nameOf),
      missingAutocomplete: autocompleteExpected.map(nameOf),
      wrongInputTypes,
    };
  });
}

/**
 * Boş formu göndermeyi dener ve validasyonun devreye girip girmediğine bakar.
 * Sayfa değişmediyse ve hata mesajı çıktıysa validasyon çalışıyor demektir.
 */
async function testEmptySubmit(
  page: Page,
  form: ElementHandle<SVGElement | HTMLElement>,
): Promise<"validated" | "submitted_without_validation" | "unknown"> {
  const urlBefore = page.url();

  // Tarayıcının kendi validasyonu zaten engelliyor mu?
  const nativeInvalid = await form.evaluate((el) => !(el as HTMLFormElement).checkValidity()).catch(() => false);
  if (nativeInvalid) return "validated";

  const submit = await form.$('button[type="submit"], input[type="submit"], button:not([type])');
  if (!submit) return "unknown";

  await submit.click({ timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(1500);

  const hasVisibleError = await page
    .evaluate(() => {
      const selectors = [
        '[aria-invalid="true"]',
        ".error:not(:empty)",
        ".invalid-feedback",
        ".field-error",
        ".form-error",
        '[role="alert"]',
        ".wpcf7-not-valid-tip",
      ];
      return selectors.some((s) =>
        Array.from(document.querySelectorAll<HTMLElement>(s)).some((el) => el.offsetParent !== null),
      );
    })
    .catch(() => false);

  if (hasVisibleError) return "validated";
  if (page.url() !== urlBefore) return "submitted_without_validation";
  return "unknown";
}
