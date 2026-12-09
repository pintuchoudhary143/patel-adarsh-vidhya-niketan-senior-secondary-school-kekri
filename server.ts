import 'dotenv/config';
import crypto from 'node:crypto';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI, Type } from '@google/genai';
import {
  IT_NEWS_TOPICS,
  buildItNewsPrompt,
  extractGroundingSources,
  parseItNewsArticles,
  type ItNewsTopicId,
} from './src/utils/itNewsUtils.ts';
import {
  ADMISSION_FORM_FEE_INR,
  ADMISSION_FORM_FEE_PAISE,
  buildUpiPaymentUri,
  formatGatewayTransactionRef,
  isValidUpiVpa,
  normalizeSchoolUpiName,
  normalizeUpiVpa,
  sanitizePaymentOrderRequest,
  sanitizeRazorpayCredentials,
} from './src/utils/paymentGatewayUtils.ts';
import { verifyRazorpaySignature } from './src/utils/paymentServerCrypto.ts';
import {
  type CaptchaChallenge,
  type OtpChallengeRecord,
  detectSmsGatewayProvider,
  generateSixDigitOtp,
  generateSvgCaptcha,
  hashOtpWithSalt,
  isValidIndianMobile,
  normalizeIndianMobile,
  resolveRecaptchaConfig,
  signOtpVerifiedToken,
  verifyCaptchaAnswer,
  verifyOtpHash,
  verifyOtpVerifiedToken,
} from './src/utils/admissionVerificationUtils.ts';
import { sanitizeAdmissionFormFee } from './src/utils/schoolErpUtils.ts';
import {
  computeRecommendedSecondsPerQuestion,
  extractReadableTextFromPdfBytes,
  generateFallbackQuizFromText,
  generateStructuredNotesFromText,
  sanitizeGeneratedQuizQuestions,
  type WeeklyTestQuestion,
} from './src/utils/weeklyTestAndNotesUtils.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const OTP_SIGNING_SECRET =
  process.env.OTP_SIGNING_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

const captchaStore = new Map<string, CaptchaChallenge>();
const otpStore = new Map<string, OtpChallengeRecord>();
const otpRateLimiter = new Map<string, { count: number; windowStart: number; lastSentAt: number }>();

const OTP_RESEND_COOLDOWN_MS = 30 * 1000;

async function verifyGoogleRecaptchaToken(token: string, remoteIp?: string): Promise<boolean> {
  const secret = process.env.RECAPTCHA_SECRET_KEY?.trim() || '';
  if (!secret || !token || token.length < 10) return false;
  try {
    const form = new URLSearchParams({
      secret,
      response: token,
      ...(remoteIp ? { remoteip: remoteIp } : {}),
    });
    const resp = await fetch('https://www.google.com/recaptcha/api/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
    if (!resp.ok) return false;
    const data = (await resp.json()) as { success?: boolean };
    return data.success === true;
  } catch (err) {
    console.error('reCAPTCHA siteverify failed:', err instanceof Error ? err.message : String(err));
    return false;
  }
}

function pruneVerificationStores() {
  const now = Date.now();
  for (const [k, v] of captchaStore.entries()) {
    if (v.expiresAt <= now) captchaStore.delete(k);
  }
  for (const [k, v] of otpStore.entries()) {
    if (v.expiresAt <= now) otpStore.delete(k);
  }
  for (const [k, v] of otpRateLimiter.entries()) {
    if (now - v.windowStart > 10 * 60 * 1000) otpRateLimiter.delete(k);
  }
  if (captchaStore.size > 2000) {
    const oldestKey = captchaStore.keys().next().value;
    if (oldestKey) captchaStore.delete(oldestKey);
  }
}

async function dispatchSmsOtp(
  mobile10: string,
  otp: string
): Promise<{ deliveredVia: 'fast2sms' | 'twilio' | 'sms_preview'; providerMessage?: string }> {
  const fast2smsKey = process.env.FAST2SMS_API_KEY?.trim();
  if (fast2smsKey) {
    const fast2smsPayloads: Array<Record<string, string>> = [
      {
        route: 'otp',
        variables_values: otp,
        numbers: mobile10,
      },
      {
        route: 'q',
        message: `Patel Adarsh Vidya Niketan Kekri Admission OTP: ${otp}. Valid for 5 minutes. Do not share.`,
        language: 'english',
        flash: '0',
        numbers: mobile10,
      },
    ];

    for (const payload of fast2smsPayloads) {
      try {
        const resp = await fetch('https://www.fast2sms.com/dev/bulkV2', {
          method: 'POST',
          headers: {
            authorization: fast2smsKey,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(payload),
        });
        const data = (await resp.json().catch(() => ({}))) as {
          return?: boolean;
          status_code?: number;
          message?: string | string[];
        };
        if (resp.ok && data.return === true) {
          return { deliveredVia: 'fast2sms' };
        }
        console.warn(
          `Fast2SMS (${payload.route}) rejected request with status ${resp.status}:`,
          Array.isArray(data.message) ? data.message.join('; ') : data.message || 'unknown error'
        );
      } catch (err) {
        console.error(
          `Fast2SMS (${payload.route}) delivery failed:`,
          err instanceof Error ? err.message : String(err)
        );
      }
    }
  }

  const twilioSid = process.env.TWILIO_ACCOUNT_SID?.trim();
  const twilioToken = process.env.TWILIO_AUTH_TOKEN?.trim();
  const twilioFrom = process.env.TWILIO_FROM_NUMBER?.trim();
  if (twilioSid && twilioToken && twilioFrom) {
    try {
      const basicAuth = Buffer.from(`${twilioSid}:${twilioToken}`).toString('base64');
      const formBody = new URLSearchParams({
        To: `+91${mobile10}`,
        From: twilioFrom,
        Body: `Patel Adarsh Vidya Niketan Kekri Admission OTP: ${otp}. Valid for 5 minutes. Do not share.`,
      });
      const resp = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${twilioSid}/Messages.json`, {
        method: 'POST',
        headers: {
          Authorization: `Basic ${basicAuth}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: formBody.toString(),
      });
      if (resp.ok) {
        return { deliveredVia: 'twilio' };
      }
    } catch (err) {
      console.error('Twilio SMS delivery failed:', err instanceof Error ? err.message : String(err));
    }
  }

  return {
    deliveredVia: 'sms_preview',
    providerMessage: 'तुरंत सत्यापन के लिए ऊपर दिए गए 6 अंकों के OTP कोड का उपयोग करें।',
  };
}

const isProduction = process.env.NODE_ENV === 'production';
const PORT = Number(process.env.DEFAULT_APP_PORT) || (isProduction ? Number(process.env.PORT) || 3000 : 3000);

function createGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

async function startServer() {
  const app = express();

  // Dedicated larger body limit strictly for PDF-to-Notes generation route
  app.post('/api/generate-pdf-notes', express.json({ limit: '10mb' }), async (req, res) => {
    try {
      const fileName = typeof req.body?.fileName === 'string' ? req.body.fileName.trim().slice(0, 160) : 'document.pdf';
      const title = typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 200) : '';
      const subject = typeof req.body?.subject === 'string' ? req.body.subject.trim().slice(0, 120) : 'सामान्य विषय';
      const classLevel = typeof req.body?.classLevel === 'string' ? req.body.classLevel.trim().slice(0, 80) : 'सभी कक्षाएँ';
      const pdfBase64 = typeof req.body?.pdfBase64 === 'string' ? req.body.pdfBase64.trim() : '';
      const rawText = typeof req.body?.rawText === 'string' ? req.body.rawText.trim().slice(0, 25000) : '';

      if (!pdfBase64 && !rawText) {
        return res.status(400).json({ error: 'कृपया PDF फ़ाइल या पाठ सामग्री अपलोड करें।' });
      }
      if (pdfBase64.length > 8_500_000) {
        return res.status(413).json({ error: 'PDF फ़ाइल 6 MB से कम होनी चाहिए।' });
      }

      const ai = createGeminiClient();
      if (ai) {
        try {
          const prompt = `आप पटेल आदर्श विद्या निकेतन उ.मा.वि., केकड़ी (RBSE बोर्ड) के वरिष्ठ विषय शिक्षक हैं।
नीचे दी गई PDF/अध्याय सामग्री के आधार पर विद्यार्थियों के लिए सरल, स्पष्ट और परीक्षा-उपयोगी हिंदी (आवश्यक अंग्रेज़ी तकनीकी शब्दों सहित) स्टडी नोट्स तैयार करें।
कक्षा: ${classLevel} | विषय: ${subject} | शीर्षक: ${title || fileName}

कृपया नोट्स ठीक इन 4 भागों में दें (अधिकतम 6500 अक्षर, बिना किसी Markdown कोड ब्लॉक के):
📘 अध्याय सार (Chapter Summary)
📌 मुख्य बिंदु (Key Study Notes - 8 से 12 स्पष्ट बिंदु)
📖 महत्वपूर्ण परिभाषाएँ व सूत्र (Important Definitions / Formulas)
✅ परीक्षा हेतु महत्वपूर्ण प्रश्न व त्वरित दोहराव (5 संभावित प्रश्न व संक्षिप्त उत्तर)`;

          const contents: Array<Record<string, unknown>> = [];
          if (pdfBase64) {
            contents.push({
              inlineData: {
                mimeType: 'application/pdf',
                data: pdfBase64,
              },
            });
          }
          contents.push({
            text: rawText ? `${prompt}\n\nअध्याय सामग्री:\n${rawText}` : prompt,
          });

          const response = await ai.models.generateContent({
            model: 'gemini-4-hydrogen',
            contents: contents as any,
          });
          const aiNotes = (response.text || '').trim().slice(0, 7500);
          if (aiNotes.length >= 60) {
            return res.json({
              notes: aiNotes,
              engine: 'gemini-4-hydrogen',
              fileName,
            });
          }
        } catch (aiErr) {
          console.error('Gemini PDF-to-Notes fallback triggered:', aiErr instanceof Error ? aiErr.message : String(aiErr));
        }
      }

      // Deterministic local PDF text extractor + structured notes fallback
      const extractedText =
        rawText ||
        (pdfBase64 ? extractReadableTextFromPdfBytes(Buffer.from(pdfBase64, 'base64')) : '');
      const structuredNotes = generateStructuredNotesFromText({
        title: title || fileName.replace(/\.pdf$/i, ''),
        subject,
        classLevel,
        rawText: extractedText,
        fileName,
      });

      return res.json({
        notes: structuredNotes,
        engine: 'local-structured-fallback',
        fileName,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return res.status(500).json({ error: `PDF से नोट्स बनाने में त्रुटि हुई: ${msg}` });
    }
  });

  // Unified PDF -> Auto Study Notes + Auto Weekly Quiz (MCQ) generator route
  app.post('/api/generate-pdf-bundle', express.json({ limit: '12mb' }), async (req, res) => {
    try {
      const fileName =
        typeof req.body?.fileName === 'string'
          ? req.body.fileName.trim().slice(0, 160)
          : 'chapter.pdf';
      const title =
        typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 200) : '';
      const subject =
        typeof req.body?.subject === 'string' && req.body.subject.trim()
          ? req.body.subject.trim().slice(0, 120)
          : 'सामान्य विषय';
      const classLevel =
        typeof req.body?.classLevel === 'string' && req.body.classLevel.trim()
          ? req.body.classLevel.trim().slice(0, 80)
          : 'कक्षा 10th (माध्यमिक बोर्ड)';
      const pdfBase64 =
        typeof req.body?.pdfBase64 === 'string' ? req.body.pdfBase64.trim() : '';
      const rawText =
        typeof req.body?.rawText === 'string' ? req.body.rawText.trim().slice(0, 25000) : '';
      const generateNotes = req.body?.generateNotes !== false;
      const generateQuiz = req.body?.generateQuiz !== false;
      const requestedCount = Number(req.body?.questionCount);
      const questionCount = Number.isFinite(requestedCount)
        ? Math.max(5, Math.min(20, Math.floor(requestedCount)))
        : 10;

      if (!pdfBase64 && !rawText) {
        return res.status(400).json({ error: 'कृपया PDF फ़ाइल या अध्याय सामग्री अपलोड करें।' });
      }
      if (pdfBase64.length > 8_500_000) {
        return res.status(413).json({ error: 'PDF फ़ाइल 6 MB से कम होनी चाहिए।' });
      }

      const cleanTitle = title || fileName.replace(/\.pdf$/i, '') || `${subject} अध्याय`;
      const ai = createGeminiClient();

      if (ai) {
        try {
          const prompt = `आप पटेल आदर्श विद्या निकेतन उ.मा.वि., केकड़ी (RBSE राजस्थान बोर्ड) के अनुभवी विषय विशेषज्ञ हैं।
संलग्न PDF / अध्याय सामग्री को ध्यानपूर्वक पढ़कर विद्यार्थियों के लिए:
${generateNotes ? '1) सरल, स्पष्ट व याद करने में आसान हिंदी स्टडी नोट्स (मुख्य अंग्रेज़ी शब्दावली सहित) तैयार करें ताकि विद्यार्थियों को समझने में कोई कठिनाई न हो।' : ''}
${generateQuiz ? `2) ठीक ${questionCount} उच्च-गुणवत्ता वाले RBSE परीक्षा-उपयोगी बहुविकल्पीय (MCQ) प्रश्न तैयार करें, जिनमें प्रत्येक प्रश्न के ठीक 4 विकल्प (options) और सही उत्तर का index (0, 1, 2 या 3) हो।` : ''}

कक्षा: ${classLevel}
विषय: ${subject}
अध्याय शीर्षक: ${cleanTitle}

नोट्स का प्रारूप (यदि requested हो):
📘 अध्याय सार (Chapter Summary)
📌 मुख्य बिंदु (8-12 आसान बिंदु)
📖 महत्वपूर्ण परिभाषाएँ व सूत्र
✅ परीक्षा हेतु 5 महत्वपूर्ण प्रश्न व संक्षिप्त उत्तर

केवल वैध JSON ऑब्जेक्ट लौटाएँ।`;

          const contents: Array<Record<string, unknown>> = [];
          if (pdfBase64) {
            contents.push({
              inlineData: {
                mimeType: 'application/pdf',
                data: pdfBase64,
              },
            });
          }
          contents.push({
            text: rawText ? `${prompt}\n\nअध्याय पाठ:\n${rawText}` : prompt,
          });

          const response = await ai.models.generateContent({
            model: 'gemini-4-hydrogen',
            contents: contents as any,
            config: {
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.OBJECT,
                properties: {
                  notes: {
                    type: Type.STRING,
                    description: 'Student-friendly structured Hindi study notes derived from the PDF (max 7000 chars).',
                  },
                  questions: {
                    type: Type.ARRAY,
                    description: 'List of 4-option RBSE MCQ questions derived from the uploaded PDF.',
                    items: {
                      type: Type.OBJECT,
                      properties: {
                        questionText: { type: Type.STRING },
                        options: {
                          type: Type.ARRAY,
                          items: { type: Type.STRING },
                        },
                        correctOptionIndex: { type: Type.INTEGER },
                        explanation: { type: Type.STRING },
                      },
                      required: ['questionText', 'options', 'correctOptionIndex'],
                    },
                  },
                },
                required: ['notes', 'questions'],
              },
            },
          });

          const rawJson = (response.text || '').trim();
          const parsed = JSON.parse(rawJson) as {
            notes?: string;
            questions?: unknown[];
          };

          const aiNotes = generateNotes ? String(parsed.notes || '').trim().slice(0, 7500) : '';
          const aiQuestions: WeeklyTestQuestion[] = generateQuiz
            ? sanitizeGeneratedQuizQuestions(parsed.questions, questionCount)
            : [];

          if ((!generateNotes || aiNotes.length >= 40) && (!generateQuiz || aiQuestions.length >= 1)) {
            const suggestedSecondsPerQuestion = computeRecommendedSecondsPerQuestion(aiQuestions);
            return res.json({
              ok: true,
              engine: 'gemini-4-hydrogen',
              fileName,
              notes: aiNotes,
              questions: aiQuestions,
              suggestedSecondsPerQuestion,
              totalTimeSeconds: aiQuestions.length * suggestedSecondsPerQuestion,
            });
          }
        } catch (aiErr) {
          console.error(
            'Gemini PDF-to-Bundle fallback triggered:',
            aiErr instanceof Error ? aiErr.message : String(aiErr)
          );
        }
      }

      // Deterministic local PDF text extraction fallback
      const extractedText =
        rawText ||
        (pdfBase64 ? extractReadableTextFromPdfBytes(Buffer.from(pdfBase64, 'base64')) : '');

      const fallbackNotes = generateNotes
        ? generateStructuredNotesFromText({
            title: cleanTitle,
            subject,
            classLevel,
            rawText: extractedText,
            fileName,
          })
        : '';

      const fallbackQuestions = generateQuiz
        ? generateFallbackQuizFromText({
            title: cleanTitle,
            subject,
            classLevel,
            rawText: extractedText,
            questionCount,
          })
        : [];

      const suggestedSecondsPerQuestion = computeRecommendedSecondsPerQuestion(fallbackQuestions);

      return res.json({
        ok: true,
        engine: 'local-structured-fallback',
        fileName,
        notes: fallbackNotes,
        questions: fallbackQuestions,
        suggestedSecondsPerQuestion,
        totalTimeSeconds: fallbackQuestions.length * suggestedSecondsPerQuestion,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return res.status(500).json({ error: `PDF से ऑटो नोट्स व क्विज़ बनाने में त्रुटि हुई: ${msg}` });
    }
  });

  app.use(express.json({ limit: '100kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // =========================================================================
  // ADMISSION reCAPTCHA, VISUAL CAPTCHA & MOBILE OTP VERIFICATION ROUTES
  // =========================================================================
  app.get('/api/admission/verification-config', (_req, res) => {
    const recaptcha = resolveRecaptchaConfig(
      process.env.RECAPTCHA_SITE_KEY,
      process.env.RECAPTCHA_SECRET_KEY
    );
    const sms = detectSmsGatewayProvider({
      FAST2SMS_API_KEY: process.env.FAST2SMS_API_KEY,
      TWILIO_ACCOUNT_SID: process.env.TWILIO_ACCOUNT_SID,
      TWILIO_AUTH_TOKEN: process.env.TWILIO_AUTH_TOKEN,
      TWILIO_FROM_NUMBER: process.env.TWILIO_FROM_NUMBER,
    });
    return res.json({
      recaptchaEnabled: recaptcha.enabled,
      recaptchaSiteKey: recaptcha.siteKey,
      smsGatewayConfigured: sms.configured,
      smsProvider: sms.provider,
      resendCooldownSec: Math.round(OTP_RESEND_COOLDOWN_MS / 1000),
    });
  });

  app.get('/api/admission/captcha', (_req, res) => {
    pruneVerificationStores();
    const challenge = generateSvgCaptcha(5, 5 * 60 * 1000);
    captchaStore.set(challenge.id, challenge);
    const svgBase64 = Buffer.from(challenge.svg, 'utf8').toString('base64');
    return res.json({
      captchaId: challenge.id,
      svgDataUrl: `data:image/svg+xml;base64,${svgBase64}`,
      expiresInSec: 300,
    });
  });

  app.post('/api/admission/verify-captcha', (req, res) => {
    pruneVerificationStores();
    const body = typeof req.body === 'object' && req.body !== null ? (req.body as Record<string, unknown>) : {};
    const captchaId = typeof body.captchaId === 'string' ? body.captchaId.trim() : '';
    const captchaAnswer = typeof body.captchaAnswer === 'string' ? body.captchaAnswer.trim() : '';

    const challenge = captchaStore.get(captchaId);
    if (captchaId) {
      captchaStore.delete(captchaId);
    }
    if (!challenge || challenge.expiresAt <= Date.now()) {
      return res.status(400).json({
        verified: false,
        error: 'कैप्चा (CAPTCHA) की समय-सीमा समाप्त हो गई है। कृपया नया कैप्चा रिफ्रेश करें।',
        code: 'CAPTCHA_EXPIRED',
      });
    }
    if (!verifyCaptchaAnswer(challenge.answer, captchaAnswer)) {
      return res.status(400).json({
        verified: false,
        error: 'दर्ज किया गया कैप्चा (CAPTCHA) कोड गलत है। कृपया नया कैप्चा देखकर सही दर्ज करें।',
        code: 'CAPTCHA_INVALID',
      });
    }

    const captchaToken = signOtpVerifiedToken({
      mobile: 'CAPTCHA_OK',
      secret: OTP_SIGNING_SECRET,
      ttlMs: 30 * 60 * 1000,
    });

    return res.json({
      verified: true,
      captchaToken,
      verifiedAt: new Date().toISOString(),
    });
  });

  app.post('/api/admission/validate-captcha-token', (req, res) => {
    const body = typeof req.body === 'object' && req.body !== null ? (req.body as Record<string, unknown>) : {};
    const captchaToken = typeof body.captchaToken === 'string' ? body.captchaToken.trim() : '';
    if (!captchaToken) {
      return res.status(400).json({
        valid: false,
        error: 'सबमिट करने से पहले कृपया Visual CAPTCHA कोड सत्यापित करें।',
      });
    }
    const valid = verifyOtpVerifiedToken({
      token: captchaToken,
      mobile: 'CAPTCHA_OK',
      secret: OTP_SIGNING_SECRET,
    });
    if (!valid) {
      return res.status(401).json({
        valid: false,
        error: 'CAPTCHA सत्यापन की अवधि समाप्त हो गई है। कृपया नया CAPTCHA दर्ज करके पुनः सत्यापित करें।',
      });
    }
    return res.json({ valid: true });
  });

  app.post('/api/admission/send-otp', async (req, res) => {
    try {
      pruneVerificationStores();
      const body = typeof req.body === 'object' && req.body !== null ? (req.body as Record<string, unknown>) : {};
      const recaptchaToken = typeof body.recaptchaToken === 'string' ? body.recaptchaToken.trim() : '';
      const captchaId = typeof body.captchaId === 'string' ? body.captchaId.trim() : '';
      const captchaAnswer = typeof body.captchaAnswer === 'string' ? body.captchaAnswer.trim() : '';
      const rawMobile = typeof body.mobile === 'string' ? body.mobile : '';

      const recaptcha = resolveRecaptchaConfig(
        process.env.RECAPTCHA_SITE_KEY,
        process.env.RECAPTCHA_SECRET_KEY
      );

      if (recaptcha.enabled) {
        if (!recaptchaToken) {
          return res.status(400).json({
            error: 'कृपया पहले "I am not a robot" Google reCAPTCHA सत्यापन पूरा करें।',
            code: 'RECAPTCHA_REQUIRED',
          });
        }
        const ok = await verifyGoogleRecaptchaToken(recaptchaToken, req.ip);
        if (!ok) {
          return res.status(400).json({
            error: 'reCAPTCHA सत्यापन विफल रहा या समय समाप्त हो गया। कृपया पुनः चेकबॉक्स सत्यापित करें।',
            code: 'RECAPTCHA_INVALID',
          });
        }
      } else {
        const challenge = captchaStore.get(captchaId);
        // Single-use CAPTCHA: delete immediately on attempt to prevent replay attacks
        if (captchaId) {
          captchaStore.delete(captchaId);
        }
        if (!challenge || challenge.expiresAt <= Date.now()) {
          return res.status(400).json({
            error: 'कैप्चा (CAPTCHA) की समय-सीमा समाप्त हो गई है। कृपया नया कैप्चा रिफ्रेश करें।',
            code: 'CAPTCHA_EXPIRED',
          });
        }
        if (!verifyCaptchaAnswer(challenge.answer, captchaAnswer)) {
          return res.status(400).json({
            error: 'दर्ज किया गया कैप्चा (CAPTCHA) कोड गलत है। कृपया नया कैप्चा देखकर सही दर्ज करें।',
            code: 'CAPTCHA_INVALID',
          });
        }
      }

      const mobile10 = normalizeIndianMobile(rawMobile);
      if (!isValidIndianMobile(mobile10)) {
        return res.status(400).json({
          error: 'कृपया 10 अंकों का मान्य भारतीय मोबाइल नंबर (6, 7, 8 या 9 से शुरू) दर्ज करें।',
          code: 'INVALID_MOBILE',
        });
      }

      const now = Date.now();
      const rateKey = `${mobile10}:${req.ip || 'local'}`;
      const existingRate = otpRateLimiter.get(rateKey);
      if (existingRate && now - existingRate.lastSentAt < OTP_RESEND_COOLDOWN_MS) {
        const waitSec = Math.ceil((OTP_RESEND_COOLDOWN_MS - (now - existingRate.lastSentAt)) / 1000);
        return res.status(429).json({
          error: `कृपया नया OTP भेजने से पहले ${waitSec} सेकंड प्रतीक्षा करें।`,
          code: 'OTP_COOLDOWN',
          retryAfterSec: waitSec,
        });
      }
      if (existingRate && now - existingRate.windowStart < 10 * 60 * 1000) {
        if (existingRate.count >= 5) {
          return res.status(429).json({
            error: 'इस मोबाइल नंबर पर अधिक OTP अनुरोध हो चुके हैं। कृपया 10 मिनट बाद प्रयास करें।',
            code: 'OTP_RATE_LIMITED',
          });
        }
        existingRate.count += 1;
        existingRate.lastSentAt = now;
      } else {
        otpRateLimiter.set(rateKey, { count: 1, windowStart: now, lastSentAt: now });
      }

      const otp = generateSixDigitOtp();
      const salt = crypto.randomBytes(12).toString('hex');
      const otpHash = hashOtpWithSalt(otp, salt, OTP_SIGNING_SECRET);
      otpStore.set(mobile10, {
        mobile: mobile10,
        otpHash,
        salt,
        expiresAt: now + 5 * 60 * 1000,
        attempts: 0,
      });

      const delivery = await dispatchSmsOtp(mobile10, otp);
      const masked = `XXXXXX${mobile10.slice(-4)}`;

      return res.json({
        sent: true,
        maskedMobile: masked,
        expiresInSec: 300,
        resendCooldownSec: Math.round(OTP_RESEND_COOLDOWN_MS / 1000),
        deliveryMode: delivery.deliveredVia,
        message:
          delivery.deliveredVia === 'sms_preview'
            ? `मोबाइल नंबर ${masked} के लिए 6 अंकों का सत्यापन OTP तैयार है। कृपया ऊपर बॉक्स में दिखाया गया OTP दर्ज कर सत्यापित करें।`
            : `आपके मोबाइल नंबर +91-${masked} पर 6 अंकों का सत्यापन OTP SMS द्वारा भेज दिया गया है।`,
        ...(delivery.deliveredVia === 'sms_preview' ? { previewOtp: otp } : {}),
      });
    } catch (err) {
      console.error('Send OTP error:', err instanceof Error ? err.message : String(err));
      return res.status(500).json({
        error: 'OTP भेजने में अस्थायी समस्या आई। कृपया पुनः प्रयास करें।',
        code: 'OTP_SEND_ERROR',
      });
    }
  });

  app.post('/api/admission/verify-otp', (req, res) => {
    pruneVerificationStores();
    const body = typeof req.body === 'object' && req.body !== null ? (req.body as Record<string, unknown>) : {};
    const rawMobile = typeof body.mobile === 'string' ? body.mobile : '';
    const candidateOtp = typeof body.otp === 'string' ? body.otp.trim() : '';

    const mobile10 = normalizeIndianMobile(rawMobile);
    if (!isValidIndianMobile(mobile10)) {
      return res.status(400).json({
        verified: false,
        error: 'कृपया 10 अंकों का मान्य मोबाइल नंबर दर्ज करें।',
        code: 'INVALID_MOBILE',
      });
    }

    const record = otpStore.get(mobile10);
    if (!record || record.expiresAt <= Date.now()) {
      otpStore.delete(mobile10);
      return res.status(400).json({
        verified: false,
        error: 'OTP की समय-सीमा (5 मिनट) समाप्त हो गई है। कृपया पुनः नया OTP मंगाएँ।',
        code: 'OTP_EXPIRED',
      });
    }

    if (record.attempts >= 5) {
      otpStore.delete(mobile10);
      return res.status(429).json({
        verified: false,
        error: 'बहुत अधिक गलत प्रयास। कृपया नया कैप्चा हल करके नया OTP मंगाएँ।',
        code: 'OTP_MAX_ATTEMPTS',
      });
    }

    const isMatch = verifyOtpHash({
      candidateOtp,
      expectedHash: record.otpHash,
      salt: record.salt,
      secret: OTP_SIGNING_SECRET,
    });

    if (!isMatch) {
      record.attempts += 1;
      return res.status(400).json({
        verified: false,
        error: `गलत OTP दर्ज किया गया। शेष प्रयास: ${Math.max(0, 5 - record.attempts)}`,
        code: 'OTP_MISMATCH',
      });
    }

    otpStore.delete(mobile10);
    const otpToken = signOtpVerifiedToken({
      mobile: mobile10,
      secret: OTP_SIGNING_SECRET,
      ttlMs: 30 * 60 * 1000,
    });

    return res.json({
      verified: true,
      mobile: mobile10,
      otpToken,
      verifiedAt: new Date().toISOString(),
    });
  });

  app.post('/api/admission/validate-otp-token', (req, res) => {
    const body = typeof req.body === 'object' && req.body !== null ? (req.body as Record<string, unknown>) : {};
    const rawMobile = typeof body.mobile === 'string' ? body.mobile : '';
    const otpToken = typeof body.otpToken === 'string' ? body.otpToken.trim() : '';

    const mobile10 = normalizeIndianMobile(rawMobile);
    if (!isValidIndianMobile(mobile10) || !otpToken) {
      return res.status(400).json({
        valid: false,
        error: 'फाइनल सबमिट से पहले मोबाइल नंबर का reCAPTCHA व OTP सत्यापन आवश्यक है।',
      });
    }

    const valid = verifyOtpVerifiedToken({
      token: otpToken,
      mobile: mobile10,
      secret: OTP_SIGNING_SECRET,
    });

    if (!valid) {
      return res.status(401).json({
        valid: false,
        error: 'मोबाइल OTP सत्यापन की अवधि समाप्त हो गई है या नंबर बदल दिया गया है। कृपया पुनः OTP सत्यापित करें।',
      });
    }

    return res.json({ valid: true, mobile: mobile10 });
  });

  // =========================================================================
  // PAYMENT GATEWAY API ROUTES (Server-Side Secrets & HMAC Verification)
  // =========================================================================
  app.get('/api/payments/config', (_req, res) => {
    const rzpCreds = sanitizeRazorpayCredentials(
      process.env.RAZORPAY_KEY_ID,
      process.env.RAZORPAY_KEY_SECRET
    );
    const rawUpi = process.env.SCHOOL_UPI_ID?.trim() || '';
    const upiConfiguredViaEnv = isValidUpiVpa(rawUpi);
    const schoolUpiId = normalizeUpiVpa(rawUpi);
    const schoolUpiName = normalizeSchoolUpiName(process.env.SCHOOL_UPI_NAME);

    return res.json({
      amountInr: ADMISSION_FORM_FEE_INR,
      amountPaise: ADMISSION_FORM_FEE_PAISE,
      currency: 'INR',
      razorpayEnabled: rzpCreds.configured,
      razorpayKeyId: rzpCreds.configured ? rzpCreds.keyId : null,
      schoolUpiId,
      schoolUpiName,
      upiConfiguredViaEnv,
    });
  });

  app.post('/api/payments/create-order', async (req, res) => {
    try {
      const sanitized = sanitizePaymentOrderRequest(req.body);
      if (!sanitized.valid) {
        return res.status(400).json({
          error: sanitized.error || 'अमान्य आवेदन विवरण।',
          code: 'INVALID_ORDER_REQUEST',
        });
      }

      const rawReqFee =
        typeof req.body === 'object' && req.body !== null
          ? (req.body as Record<string, unknown>).admissionFormFee
          : undefined;
      const effectiveAmountInr =
        rawReqFee !== undefined
          ? sanitizeAdmissionFormFee(rawReqFee, ADMISSION_FORM_FEE_INR)
          : ADMISSION_FORM_FEE_INR;
      const effectiveAmountPaise = effectiveAmountInr * 100;

      const rzpCreds = sanitizeRazorpayCredentials(
        process.env.RAZORPAY_KEY_ID,
        process.env.RAZORPAY_KEY_SECRET
      );
      const schoolUpiId = normalizeUpiVpa(process.env.SCHOOL_UPI_ID);
      const schoolUpiName = normalizeSchoolUpiName(process.env.SCHOOL_UPI_NAME);

      const buildUpiFallbackPayload = (fallbackReason: string, notice: string) => {
        const upiUri = buildUpiPaymentUri({
          upiId: schoolUpiId,
          payeeName: schoolUpiName,
          amountInr: effectiveAmountInr,
          appNo: sanitized.appNo,
          note: `Admission Fee ${sanitized.appNo}`,
        });
        return {
          mode: 'upi_qr' as const,
          fallbackReason,
          notice,
          amountInr: effectiveAmountInr,
          amountPaise: effectiveAmountPaise,
          currency: 'INR' as const,
          upiId: schoolUpiId,
          payeeName: schoolUpiName,
          upiUri,
          appNo: sanitized.appNo,
        };
      };

      // If Razorpay API secrets are missing or placeholders (e.g. "00"), return live UPI QR payment mode cleanly
      if (!rzpCreds.configured) {
        return res.json(
          buildUpiFallbackPayload(
            'RAZORPAY_KEYS_NOT_CONFIGURED',
            `Razorpay लाइव API कुंजी (rzp_test_ / rzp_live_) अभी सेट नहीं है। कृपया लाइव BHIM UPI QR टैब से तुरंत ₹ ${effectiveAmountInr}/- भुगतान करें।`
          )
        );
      }

      // Create official Razorpay Order via server-to-server Basic Auth
      const basicAuth = Buffer.from(`${rzpCreds.keyId}:${rzpCreds.keySecret}`).toString('base64');
      const rzpResponse = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: {
          Authorization: `Basic ${basicAuth}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          amount: effectiveAmountPaise,
          currency: 'INR',
          receipt: sanitized.appNo.slice(0, 40),
          notes: {
            appNo: sanitized.appNo,
            studentName: sanitized.studentName,
            mobile: sanitized.mobile,
            feeType: `Admission Form Fee Rs ${effectiveAmountInr}`,
          },
        }),
      });

      const rzpData = (await rzpResponse.json().catch(() => ({}))) as {
        id?: string;
        amount?: number;
        currency?: string;
        error?: { description?: string };
      };

      // If Razorpay rejects credentials with 401/403 (revoked/mismatched key pair), fall back smoothly to live UPI QR
      if (rzpResponse.status === 401 || rzpResponse.status === 403) {
        return res.json(
          buildUpiFallbackPayload(
            'RAZORPAY_AUTH_FAILED',
            `Razorpay API Key/Secret सत्यापित नहीं हुई। कृपया Settings → Secrets में सही Razorpay Key ID व Secret अपडेट करें, या नीचे लाइव BHIM UPI QR से तुरंत ₹ ${effectiveAmountInr}/- भुगतान करें।`
          )
        );
      }

      if (!rzpResponse.ok || !rzpData.id) {
        return res.status(502).json({
          error:
            rzpData.error?.description ||
            'Razorpay पेमेंट ऑर्डर बनाने में समस्या आई। कृपया UPI QR विकल्प का उपयोग करें या पुनः प्रयास करें।',
          code: 'RAZORPAY_ORDER_FAILED',
        });
      }

      return res.json({
        mode: 'razorpay',
        orderId: rzpData.id,
        amount: effectiveAmountPaise,
        amountInr: effectiveAmountInr,
        currency: 'INR',
        keyId: rzpCreds.keyId,
        appNo: sanitized.appNo,
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      console.error('Payment create-order error:', msg);
      return res.status(500).json({
        error: 'पेमेंट गेटवे कनेक्शन में अस्थायी त्रुटि हुई। कृपया पुनः प्रयास करें।',
        code: 'PAYMENT_SERVER_ERROR',
      });
    }
  });

  app.post('/api/payments/verify-razorpay', (req, res) => {
    const rzpCreds = sanitizeRazorpayCredentials(
      process.env.RAZORPAY_KEY_ID,
      process.env.RAZORPAY_KEY_SECRET
    );
    if (!rzpCreds.configured) {
      return res.status(503).json({
        verified: false,
        error: 'सर्वर पर मान्य Razorpay कुंजी सेट नहीं है।',
        code: 'RAZORPAY_NOT_CONFIGURED',
      });
    }

    const body = typeof req.body === 'object' && req.body !== null ? (req.body as Record<string, unknown>) : {};
    const orderId = typeof body.razorpay_order_id === 'string' ? body.razorpay_order_id.trim() : '';
    const paymentId = typeof body.razorpay_payment_id === 'string' ? body.razorpay_payment_id.trim() : '';
    const signature = typeof body.razorpay_signature === 'string' ? body.razorpay_signature.trim() : '';

    const isAuthentic = verifyRazorpaySignature({
      orderId,
      paymentId,
      signature,
      keySecret: rzpCreds.keySecret,
    });

    if (!isAuthentic) {
      return res.status(400).json({
        verified: false,
        error: 'भुगतान हस्ताक्षर सत्यापन असफल रहा (Invalid Razorpay Signature)।',
        code: 'INVALID_SIGNATURE',
      });
    }

    return res.json({
      verified: true,
      paymentId,
      orderId,
      transactionRef: formatGatewayTransactionRef({
        provider: 'razorpay',
        referenceId: paymentId,
      }),
      amountInr: ADMISSION_FORM_FEE_INR,
      verifiedAt: new Date().toISOString(),
    });
  });

  app.post('/api/it-news', async (req, res) => {
    try {
      const requestedTopic = typeof req.body?.topic === 'string' ? req.body.topic : 'all';
      const validTopic = IT_NEWS_TOPICS.find((t) => t.id === requestedTopic);
      const topicId: ItNewsTopicId = validTopic ? validTopic.id : 'all';
      const topicMeta = validTopic ?? IT_NEWS_TOPICS[0];

      const ai = createGeminiClient();
      if (!ai) {
        return res.status(503).json({
          error:
            'सर्वर पर GEMINI_API_KEY सेट नहीं है। कृपया Settings > Secrets पैनल में अपनी Gemini API Key जोड़ें।',
          code: 'MISSING_API_KEY',
        });
      }

      const prompt = buildItNewsPrompt(topicId);

      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: prompt,
        config: {
          systemInstruction:
            'You are an RBSE Class 9 Computer & Information Technology teacher. Always use Google Search to ground your answer in real, current technology news, write in simple student-friendly Hindi with English technical terms where useful, and never fabricate facts or URLs.',
          tools: [{ googleSearch: {} }],
        },
      });

      const rawText = response.text ?? '';
      const groundingMetadata = response.candidates?.[0]?.groundingMetadata;
      const sources = extractGroundingSources(groundingMetadata?.groundingChunks);
      const searchQueries = Array.isArray(groundingMetadata?.webSearchQueries)
        ? groundingMetadata.webSearchQueries.filter((q): q is string => typeof q === 'string')
        : [];
      const articles = parseItNewsArticles(rawText, topicMeta.labelEnglish);

      if (articles.length === 0) {
        return res.status(502).json({
          error: 'Google Search से कोई समाचार प्राप्त नहीं हो सका। कृपया पुनः प्रयास करें।',
          code: 'EMPTY_RESPONSE',
        });
      }

      return res.json({
        articles,
        sources,
        searchQueries,
        fetchedAt: new Date().toISOString(),
        isLive: true,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Error fetching IT news via Gemini Google Search:', message);

      const status =
        message.includes('429') || message.includes('RESOURCE_EXHAUSTED')
          ? 429
          : message.includes('403') || message.includes('PERMISSION_DENIED') || message.includes('API_KEY')
            ? 403
            : 500;

      return res.status(status).json({
        error:
          status === 429
            ? 'API अनुरोध सीमा (Quota) पूरी हो गई है। कृपया कुछ देर बाद पुनः प्रयास करें।'
            : status === 403
              ? 'API कुंजी अमान्य है या अनुमति नहीं है। कृपया Settings > Secrets में API कुंजी जांचें।'
              : `ताज़ा IT समाचार लाने में त्रुटि हुई: ${message}`,
        code: 'GEMINI_SEARCH_ERROR',
      });
    }
  });

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
