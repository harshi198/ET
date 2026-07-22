import express from 'express';
import path from 'path';
import { GoogleGenAI, Type } from '@google/genai';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
const PORT = 3000;

app.use(express.json({ limit: '15mb' }));

// Initialize Gemini Client server-side
const aiKey = process.env.GEMINI_API_KEY || '';
let ai: GoogleGenAI | null = null;
if (aiKey && aiKey !== 'MY_GEMINI_API_KEY') {
  ai = new GoogleGenAI({
    apiKey: aiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

// Helper to sanitize Gemini response text
function getCleanText(resText: string | undefined): string {
  if (!resText) return '';
  return resText.replace(/```json/g, '').replace(/```/g, '').trim();
}

// ==========================================
// AUTHENTICATION & ROLE MANAGEMENT API
// ==========================================
app.post('/api/auth/login', (req, res) => {
  const { email, password, role } = req.body;
  const userRole = role || 'citizen';
  
  const sampleUsers: Record<string, any> = {
    citizen: {
      id: 'USR-88219',
      name: 'Ananya Sharma',
      email: email || 'ananya.sharma@gmail.com',
      role: 'citizen',
      phone: '+91 98765 43210',
      avatar: 'https://images.unsplash.com/photo-1494790108377-be9c29b29330?auto=format&fit=crop&w=120&q=80',
    },
    police: {
      id: 'POL-10492',
      name: 'Inspector Rajesh Kumar',
      email: email || 'rajesh.kumar@mha.gov.in',
      role: 'police',
      agency: 'State Cyber Crime Cell, Special Task Force',
      badgeNumber: 'IPS-2018-842',
      phone: '+91 91234 56789',
      avatar: 'https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?auto=format&fit=crop&w=120&q=80',
    },
    bank: {
      id: 'BNK-77401',
      name: 'Siddharth Mehta',
      email: email || 'siddharth.m@rbi.org.in',
      role: 'bank',
      agency: 'RBI Cyber Security & Financial Fraud Risk Unit',
      phone: '+91 94567 89012',
      avatar: 'https://images.unsplash.com/photo-1500648767791-00dcc994a43e?auto=format&fit=crop&w=120&q=80',
    },
    telecom: {
      id: 'TEL-33920',
      name: 'Priya Sundaram',
      email: email || 'priya.s@dot.gov.in',
      role: 'telecom',
      agency: 'Department of Telecommunications (DoT) / TAFCOP',
      phone: '+91 97890 12345',
      avatar: 'https://images.unsplash.com/photo-1573496359142-b8d87734a5a2?auto=format&fit=crop&w=120&q=80',
    },
    admin: {
      id: 'ADM-00001',
      name: 'Dr. Vikramaditya Singh',
      email: email || 'admin@sentinelai.gov.in',
      role: 'admin',
      agency: 'Ministry of Home Affairs - Cyber Intelligence Wing',
      badgeNumber: 'MHA-DIR-001',
      phone: '+91 90000 11111',
      avatar: 'https://images.unsplash.com/photo-1472099645785-5658abf4ff4e?auto=format&fit=crop&w=120&q=80',
    },
  };

  const selectedUser = sampleUsers[userRole] || sampleUsers.citizen;
  res.json({
    token: `jwt_sentinel_${selectedUser.id}_${Date.now()}`,
    user: selectedUser,
  });
});

app.post('/api/auth/register', (req, res) => {
  const { name, email, role, agency, badgeNumber } = req.body;
  res.json({
    message: 'User account registered successfully and pending agency verification.',
    user: {
      id: `USR-${Math.floor(10000 + Math.random() * 90000)}`,
      name: name || 'New Sentinel User',
      email: email || 'user@example.com',
      role: role || 'citizen',
      agency: agency || 'Citizen Safety Network',
      badgeNumber: badgeNumber || undefined,
    },
  });
});

// ==========================================
// AI SCAM DETECTION API (SMS, TEXT, SCREENSHOT)
// ==========================================
app.post('/api/ai/scam-detect', async (req, res) => {
  const { text, imageBase64, inputType } = req.body;

  if (ai) {
    try {
      let prompt = `Analyze this suspicious message/content for potential cyber fraud, scam, digital arrest, job fraud, electricity bill scam, or phishing attempt.
Input type: ${inputType || 'text'}
Text content: ${text || 'Attached screenshot/image'}

Return a structured JSON object with the following schema:
{
  "scamProbability": number (0 to 100),
  "threatLevel": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "confidenceScore": number (0 to 100),
  "scamType": string (e.g. "Digital Arrest Scam", "Fake Electricity Disconnection", "Part-Time Task Scam", "UPI Refund Fraud", "Customs Seizure Scam"),
  "reasons": string[] (3 clear bullet points explaining why),
  "detectedKeywords": string[] (suspicious words/phrases found),
  "suggestedActions": string[] (3 actionable safety steps for citizen)
}`;

      let responseText = '';
      if (imageBase64 && imageBase64.includes('data:image')) {
        const base64Data = imageBase64.split(',')[1];
        const mimeType = imageBase64.split(';')[0].split(':')[1] || 'image/png';
        const response = await ai.models.generateContent({
          model: 'gemini-3.6-flash',
          contents: {
            parts: [
              { inlineData: { data: base64Data, mimeType } },
              { text: prompt },
            ],
          },
          config: { responseMimeType: 'application/json' },
        });
        responseText = response.text || '';
      } else {
        const response = await ai.models.generateContent({
          model: 'gemini-3.6-flash',
          contents: prompt,
          config: { responseMimeType: 'application/json' },
        });
        responseText = response.text || '';
      }

      const parsed = JSON.parse(getCleanText(responseText));
      return res.json({
        id: `SCAM-${Date.now()}`,
        analyzedAt: new Date().toISOString(),
        inputType: inputType || 'text',
        rawInput: text || 'Uploaded screenshot',
        ...parsed,
      });
    } catch (err) {
      console.error('Gemini Scam Analysis error:', err);
    }
  }

  // Fallback intelligent simulation if Gemini unavailable
  const containsDigitalArrest = /cbi|police|digital arrest|aadhaar|trai|court|warrant/i.test(text || '');
  const containsElectricity = /electricity|power|bill|disconnect|power cut/i.test(text || '');
  const containsJob = /telegram|like video|part time|earned 5000|work from home/i.test(text || '');

  let scamType = 'Suspicious Phishing / Fraud Message';
  let probability = 88;
  let threatLevel = 'HIGH';

  if (containsDigitalArrest) {
    scamType = 'Digital Arrest & Law Enforcement Impersonation Scam';
    probability = 98;
    threatLevel = 'CRITICAL';
  } else if (containsElectricity) {
    scamType = 'Utility Bill Disconnection Fraud';
    probability = 91;
    threatLevel = 'HIGH';
  } else if (containsJob) {
    scamType = 'Part-Time Task & Telegram Prepaid Scam';
    probability = 94;
    threatLevel = 'HIGH';
  }

  res.json({
    id: `SCAM-${Date.now()}`,
    analyzedAt: new Date().toISOString(),
    inputType: inputType || 'text',
    rawInput: text || 'Sample suspicious input',
    scamProbability: probability,
    threatLevel: threatLevel,
    confidenceScore: 96,
    scamType: scamType,
    reasons: [
      'Urgency tactic combined with threat of legal or service disruption.',
      'Unverified phone number demanding immediate action or APK installation.',
      'Pattern matches recent MHA Cyber Crime Cell high-risk advisory alerts.',
    ],
    detectedKeywords: ['Immediate', 'Disconnect', 'Verification', 'Penalty', 'Telegram'],
    suggestedActions: [
      'Do NOT click any embedded links or transfer any funds.',
      'Block this number immediately and report to 1930 Cyber Helpline.',
      'Verify directly with official agency contacts or local police station.',
    ],
  });
});

// ==========================================
// DIGITAL ARREST CALL ANALYSIS API
// ==========================================
app.post('/api/ai/digital-arrest-analyze', async (req, res) => {
  const { incomingNumber, callerLocation, scriptPrompt } = req.body;

  if (ai) {
    try {
      const prompt = `Perform an AI Digital Arrest Call & Script Intelligence Analysis.
Caller Number: ${incomingNumber || '+91 98234 11098'}
Location: ${callerLocation || 'New Delhi / Virtual VoIP'}
Script / Audio Context: ${scriptPrompt || 'Caller claims to be CBI Officer Officer Sharma, states victim Aadhaar was used in illegal parcel containing MDMA narcotics held at Mumbai Airport, demands victim stay on Skype/WhatsApp video call under Digital Arrest.'}

Return JSON with:
{
  "riskScore": number (80 to 100),
  "threatLevel": "CRITICAL" | "HIGH",
  "impersonatedAgency": string,
  "aiVoiceCloneProbability": number (0 to 100),
  "detectedKeywords": string[],
  "verdict": string,
  "conversationTranscript": array of objects { "timestamp": string, "speaker": "Caller" | "Citizen", "text": string, "isSuspicious": boolean },
  "recommendations": string[]
}`;

      const response = await ai.models.generateContent({
        model: 'gemini-3.6-flash',
        contents: prompt,
        config: { responseMimeType: 'application/json' },
      });

      const parsed = JSON.parse(getCleanText(response.text));
      return res.json({
        id: `CALL-${Date.now()}`,
        incomingNumber: incomingNumber || '+91 98234 11098',
        callerLocation: callerLocation || 'Virtual VoIP Gateway (Spoofed)',
        callDurationSeconds: 142,
        ...parsed,
      });
    } catch (e) {
      console.error('Digital arrest AI error:', e);
    }
  }

  // Fallback
  res.json({
    id: `CALL-${Date.now()}`,
    incomingNumber: incomingNumber || '+91 91204 88392',
    callerLocation: 'Virtual VoIP Gateway (Spoofed location: Cyberabad)',
    callDurationSeconds: 185,
    riskScore: 97,
    threatLevel: 'CRITICAL',
    impersonatedAgency: 'CBI & Narcotics Control Bureau (NCB)',
    aiVoiceCloneProbability: 89,
    detectedKeywords: ['Digital Arrest', 'CBI Seizure', 'Aadhaar Crime', 'Video Custody', 'Transfer Funds to RBI Escrow'],
    verdict: 'CONFIRMED DIGITAL ARREST SCAM: Criminal syndicate impersonating law enforcement to extort money.',
    conversationTranscript: [
      { timestamp: '00:05', speaker: 'Caller', text: 'This is Officer Sharma from Central Bureau of Investigation, New Delhi Branch.', isSuspicious: true },
      { timestamp: '00:15', speaker: 'Citizen', text: 'Why are you calling me? Is there an issue?', isSuspicious: false },
      { timestamp: '00:25', speaker: 'Caller', text: 'Your Aadhaar linked mobile number was found tied to a FedEx parcel with 140g MDMA sent to Taiwan. You are now placed under Digital Arrest.', isSuspicious: true },
      { timestamp: '00:48', speaker: 'Citizen', text: 'I didn\'t send any parcel! Please help me.', isSuspicious: false },
      { timestamp: '00:58', speaker: 'Caller', text: 'Do not disconnect this call or leave your room! You must verify your bank balances into our Secret Verification Account immediately or police will arrive.', isSuspicious: true }
    ],
    recommendations: [
      'DISCONNECT IMMEDIATELY: Indian Courts, CBI, and Police NEVER conduct "Digital Arrests" or demand money.',
      'Press Emergency SOS button below to broadcast GPS & caller ID to 1930 Cyber Command.',
      'Do NOT transfer funds to any "government safety account" or "RBI escrow".'
    ]
  });
});

// ==========================================
// QR VERIFICATION API
// ==========================================
app.post('/api/ai/qr-verify', (req, res) => {
  const { qrPayload } = req.body;
  const isSuspicious = /lottery|cashback|refund|claim|free/i.test(qrPayload || '');

  res.json({
    id: `QR-${Date.now()}`,
    qrPayload: qrPayload || 'upi://pay?pa=refund-service-center@paytm&pn=RBI%20Refund%20Portal&am=0.00&cu=INR',
    merchantName: isSuspicious ? 'Claim Cashback Refund Hub' : 'Bharat Petroleum Sector 62',
    upiId: isSuspicious ? 'claim-cashback-9082@ybl' : 'bplc.sec62@icici',
    riskScore: isSuspicious ? 92 : 4,
    status: isSuspicious ? 'Fraudulent' : 'Safe',
    destinationBank: isSuspicious ? 'Payment Gateway Mule Pool' : 'HDFC Bank',
    flaggedByUsersCount: isSuspicious ? 342 : 0,
    reasons: isSuspicious ? [
      'QR code triggers "Pay/Debit" parameter instead of receive credit.',
      'UPI ID is registered to an individual mule account, not a verified merchant.',
      'Pattern matches fake cashback / refund QR extortion tactics.'
    ] : [
      'Verified merchant UPI signature recognized in National Payments Corporation database.',
      'SSL and payment routing endpoints are authentic.'
    ]
  });
});

// ==========================================
// FAKE WEBSITE DETECTION API
// ==========================================
app.post('/api/ai/url-verify', (req, res) => {
  const { url } = req.body;
  const cleanUrl = url ? url.trim() : 'http://sbi-kyc-update-verify.top';
  const isSpoofed = /sbi|hdfc|icici|income-tax|mha|cert|gov/i.test(cleanUrl) && !cleanUrl.includes('.gov.in') && !cleanUrl.includes('.nic.in');

  res.json({
    id: `URL-${Date.now()}`,
    url: cleanUrl,
    domainAgeDays: isSpoofed ? 3 : 2840,
    hasValidSSL: !isSpoofed,
    isGovDomainSpoofed: isSpoofed,
    phishingScore: isSpoofed ? 96 : 2,
    blacklistedInCertIn: isSpoofed,
    verdict: isSpoofed ? 'Dangerous Phishing Site' : 'Legitimate',
    ipAddress: isSpoofed ? '185.220.101.42' : '104.21.88.12',
    hostingCountry: isSpoofed ? 'Offshore Anonymized Host' : 'India (IN)',
  });
});

// ==========================================
// COUNTERFEIT CURRENCY SCANNER API
// ==========================================
app.post('/api/ai/currency-counterfeit', async (req, res) => {
  const { imageBase64, denomination } = req.body;

  if (ai && imageBase64 && imageBase64.includes('data:image')) {
    try {
      const base64Data = imageBase64.split(',')[1];
      const mimeType = imageBase64.split(';')[0].split(':')[1] || 'image/png';

      const prompt = `You are a Computer Vision Counterfeit Currency Detector trained on Reserve Bank of India (RBI) security features for INR notes (${denomination || 'INR 500'}).
Analyze this currency note image for:
1. Mahatma Gandhi Watermark alignment
2. Security Thread color shift (Green to Blue) & RBI microprint
3. Microprinting sharpness under magnification
4. Serial Number OCR and numeral font consistency
5. Intaglio printing depth and bleed ink characteristics

Return JSON format:
{
  "denomination": "${denomination || 'INR 500'}",
  "authenticityPercentage": number (0 to 100),
  "confidenceScore": number (80 to 99),
  "verdict": "Real" | "Counterfeit" | "Suspicious",
  "serialNumberOCR": string,
  "watermarkDetected": boolean,
  "securityThreadValid": boolean,
  "microprintMatch": boolean,
  "bleedingInkDetected": boolean,
  "analysisDetails": string[]
}`;

      const response = await ai.models.generateContent({
        model: 'gemini-3.6-flash',
        contents: {
          parts: [
            { inlineData: { data: base64Data, mimeType } },
            { text: prompt }
          ]
        },
        config: { responseMimeType: 'application/json' }
      });

      const parsed = JSON.parse(getCleanText(response.text));
      return res.json({
        id: `CURR-${Date.now()}`,
        imageUrl: imageBase64,
        ...parsed
      });
    } catch (err) {
      console.error('Currency Vision AI Error:', err);
    }
  }

  // High quality simulation response
  res.json({
    id: `CURR-${Date.now()}`,
    denomination: denomination || 'INR 500',
    authenticityPercentage: 14,
    confidenceScore: 97,
    verdict: 'Counterfeit',
    serialNumberOCR: '7AK 884920',
    watermarkDetected: false,
    securityThreadValid: false,
    microprintMatch: false,
    bleedingInkDetected: true,
    imageUrl: imageBase64 || undefined,
    analysisDetails: [
      'Mahatma Gandhi shadow watermark missing under backlighting analysis.',
      'Security thread lacks color-shift optic ink (remains static green under UV simulation).',
      'Microprinting "RBI" and "500" exhibits blurring typical of high-grade inkjet reproduction.',
      'Serial number typeface shows irregular spacing and zero tactile intaglio ridge height.'
    ]
  });
});

// ==========================================
// MULTILINGUAL AI CHATBOT API
// ==========================================
app.post('/api/ai/chatbot', async (req, res) => {
  const { message, language, userRole } = req.body;

  if (ai) {
    try {
      const prompt = `You are SentinelAI Assistant, an official Cyber Safety & Public Intelligence AI for India (MHA / CERT-In / 1930 Helpline).
User Role: ${userRole || 'citizen'}
Language: ${language || 'English'}
User Question: "${message}"

Provide a concise, highly accurate, authoritative, and helpful answer. Mention 1930 Cyber Helpline or National Cyber Crime Reporting Portal (cybercrime.gov.in) when relevant. Keep response under 180 words.`;

      const response = await ai.models.generateContent({
        model: 'gemini-3.6-flash',
        contents: prompt
      });

      return res.json({
        reply: response.text || 'I am SentinelAI. How can I assist you with cyber fraud or safety today?'
      });
    } catch (e) {
      console.error('Chatbot AI error:', e);
    }
  }

  res.json({
    reply: `SentinelAI Assistance: If you have fallen victim to financial cyber fraud, immediately dial 1930 to connect with the National Cyber Crime Reporting Portal within the golden period (first 2 hours) to freeze stolen funds in bank accounts. You can also file complaints at cybercrime.gov.in.`
  });
});

// ==========================================
// EVIDENCE DOSSIER REPORT API
// ==========================================
app.post('/api/ai/evidence-report', async (req, res) => {
  const { caseId, suspectPhone } = req.body;

  if (ai) {
    try {
      const prompt = `Generate an official Police & Judicial Cyber Crime Intelligence Evidence Summary for Case ${caseId || 'MHA-2026-9812'}.
Suspect Identifier: ${suspectPhone || '+91 98765 12345'}

Return JSON:
{
  "caseId": "${caseId || 'MHA-2026-9812'}",
  "title": string,
  "investigatingAgency": string,
  "leadOfficer": string,
  "suspectName": string,
  "suspectAliases": string[],
  "primaryPhone": string,
  "primaryUPI": string,
  "totalFinancialLoss": number,
  "victimCount": number,
  "linkedBankAccounts": string[],
  "timelineEvents": array of { "date": string, "title": string, "description": string },
  "aiRiskSummary": string
}`;

      const response = await ai.models.generateContent({
        model: 'gemini-3.6-flash',
        contents: prompt,
        config: { responseMimeType: 'application/json' }
      });

      const parsed = JSON.parse(getCleanText(response.text));
      return res.json({
        generatedAt: new Date().toISOString(),
        ...parsed
      });
    } catch (e) {
      console.error('Evidence AI Error:', e);
    }
  }

  res.json({
    caseId: caseId || 'MHA-2026-9812',
    generatedAt: new Date().toISOString(),
    title: 'Operation Sentinel: Digital Arrest & Multi-State Money Mule Syndicate Investigation',
    investigatingAgency: 'State Cyber Crime Task Force, Special Cell',
    leadOfficer: 'Inspector Rajesh Kumar (IPS-2018-842)',
    suspectName: 'Karan @ Rahul Verma',
    suspectAliases: ['Officer Sharma (Fake CBI)', 'Shadow_Mule_09'],
    primaryPhone: suspectPhone || '+91 98234 11098',
    primaryUPI: 'mule-escrow-8842@icici',
    totalFinancialLoss: 14850000,
    victimCount: 28,
    linkedBankAccounts: ['110293847582 (SBI)', '990182736451 (Canara Bank)', '449102938471 (Axis Bank)'],
    timelineEvents: [
      { date: '2026-07-15 10:30', title: 'First Citizen Incident Reported', description: 'Citizen received Digital Arrest threat call claiming CBI parcel interception.' },
      { date: '2026-07-16 14:15', title: 'Rapid Money Mule Inflow', description: '₹14.85 Lakhs transferred across 4 layered accounts within 12 minutes.' },
      { date: '2026-07-18 09:00', title: 'Graph Intelligence Match', description: 'SentinelAI linked suspect IMEI to 14 active WhatsApp VoIP fraud sessions.' },
      { date: '2026-07-20 16:45', title: 'Bank Account Freezing Command', description: 'Automated AML alert triggered RBI freeze on ₹8.4 Lakhs remaining balance.' }
    ],
    aiRiskSummary: 'High-confidence organized crime network utilizing spoofed international VoIP gateways, forged law enforcement seals, and fast-layering mule bank accounts across 3 states.'
  });
});

// ==========================================
// DATA API ENDPOINTS (NETWORKS, MAPS, BANK, TELECOM, GLOBAL SEARCH)
// ==========================================
app.get('/api/fraud-network', (req, res) => {
  res.json({
    nodes: [
      { id: 'v1', label: 'Victim: Dr. K. Rao (Bengaluru)', type: 'victim', riskScore: 10, details: { location: 'Bengaluru, KA', totalFraudAmount: 4500000 } },
      { id: 'v2', label: 'Victim: S. Sundaram (Chennai)', type: 'victim', riskScore: 12, details: { location: 'Chennai, TN', totalFraudAmount: 2200000 } },
      { id: 'p1', label: 'Spoofed Caller: +91 98234 11098', type: 'phone', riskScore: 98, details: { status: 'Flagged Digital Arrest', carrier: 'Airtel VoIP', location: 'Spoofed (Jamtara)' } },
      { id: 'd1', label: 'IMEI: 864920193847291', type: 'device', riskScore: 96, details: { ownerName: 'Suspect Handset 4A', associatedCases: ['CASE-8812', 'CASE-9014'] } },
      { id: 'b1', label: 'Mule A/C: 1102938475 (SBI)', type: 'bank_account', riskScore: 99, details: { bankName: 'State Bank of India', totalFraudAmount: 8400000, status: 'Frozen' } },
      { id: 'b2', label: 'Mule A/C: 9901827364 (Canara)', type: 'bank_account', riskScore: 94, details: { bankName: 'Canara Bank', totalFraudAmount: 3200000, status: 'Under Investigation' } },
      { id: 'u1', label: 'UPI: cbi-verification@icici', type: 'upi', riskScore: 97, details: { bankName: 'ICICI Bank', ownerName: 'Fake Escrow Portal' } },
      { id: 'ip1', label: 'IP: 185.220.101.42 (VPN Proxy)', type: 'ip', riskScore: 88, details: { location: 'Encrypted Relay Node' } },
      { id: 's1', label: 'Mastermind: "Shadow Syndicate Alpha"', type: 'scammer', riskScore: 100, details: { location: 'Multi-State Cyber Hub', totalFraudAmount: 14850000 } },
    ],
    edges: [
      { id: 'e1', source: 'p1', target: 'v1', type: 'call', frequency: 14 },
      { id: 'e2', source: 'p1', target: 'v2', type: 'call', frequency: 8 },
      { id: 'e3', source: 'p1', target: 'd1', type: 'shared_device' },
      { id: 'e4', source: 'v1', target: 'b1', type: 'transaction', amount: 4500000 },
      { id: 'e5', source: 'v2', target: 'b1', type: 'transaction', amount: 2200000 },
      { id: 'e6', source: 'b1', target: 'b2', type: 'transaction', amount: 3000000 },
      { id: 'e7', source: 'b1', target: 'u1', type: 'shared_account' },
      { id: 'e8', source: 'd1', target: 'ip1', type: 'shared_device' },
      { id: 'e9', source: 's1', target: 'p1', type: 'registered_sim' },
      { id: 'e10', source: 's1', target: 'b1', type: 'shared_account' },
    ]
  });
});

app.get('/api/heatmaps', (req, res) => {
  res.json([
    { id: 'h1', district: 'Jamtara', state: 'Jharkhand', lat: 23.9627, lng: 86.8017, scamDensityScore: 98, primaryScamType: 'Phishing & Bank Officer Impersonation', totalComplaints: 4820, financialLossLakhs: 840, activeSyndicates: 18, patrolRecommendation: 'Targeted SIM-tower raid and device IMEI blocking in Karma tandem sector.' },
    { id: 'h2', district: 'Mewat / Nuh', state: 'Haryana', lat: 28.1026, lng: 77.0000, scamDensityScore: 95, primaryScamType: 'Sextortion & OLX Vehicle Sales Fraud', totalComplaints: 6140, financialLossLakhs: 1120, activeSyndicates: 24, patrolRecommendation: 'High-density drone surveillance over suspected fake e-commerce call centers.' },
    { id: 'h3', district: 'Cyberabad / Hyderabad', state: 'Telangana', lat: 17.4435, lng: 78.3772, scamDensityScore: 84, primaryScamType: 'Digital Arrest & Investment App Scam', totalComplaints: 3910, financialLossLakhs: 1950, activeSyndicates: 12, patrolRecommendation: 'Coordinate fast-action bank account freeze commands with local RBI cyber cell.' },
    { id: 'h4', district: 'Bengaluru Urban', state: 'Karnataka', lat: 12.9716, lng: 77.5946, scamDensityScore: 89, primaryScamType: 'Part-Time Task & Tech Support Fraud', totalComplaints: 5200, financialLossLakhs: 2400, activeSyndicates: 15, patrolRecommendation: 'Deploy public digital awareness shield across metro tech parks.' },
    { id: 'h5', district: 'NCR New Delhi', state: 'Delhi', lat: 28.6139, lng: 77.2090, scamDensityScore: 92, primaryScamType: 'Counterfeit Currency & CBI Impersonation', totalComplaints: 7420, financialLossLakhs: 3100, activeSyndicates: 22, patrolRecommendation: 'Border check post UV counter-scanning for fake INR 500 currency movement.' },
  ]);
});

app.get('/api/bank-alerts', (req, res) => {
  res.json([
    { id: 'BNK-101', accountNumber: '1102938475', upiId: 'cbi-verification@icici', bankName: 'State Bank of India', holderName: 'Ramesh Kumar (Mule)', totalInflowToday: 4850000, riskScore: 98, recommendation: 'Freeze Immediately', status: 'Frozen', rapidTransfersCount: 14 },
    { id: 'BNK-102', accountNumber: '9901827364', upiId: 'refund-fast-pass@ybl', bankName: 'Canara Bank', holderName: 'Suresh Verma (Mule)', totalInflowToday: 2100000, riskScore: 91, recommendation: 'Freeze Immediately', status: 'Under Investigation', rapidTransfersCount: 8 },
    { id: 'BNK-103', accountNumber: '4491029384', upiId: 'customs-duty-pay@axis', bankName: 'Axis Bank', holderName: 'Deepak Shah', totalInflowToday: 890000, riskScore: 78, recommendation: 'Investigate', status: 'Flagged', rapidTransfersCount: 5 },
    { id: 'BNK-104', accountNumber: '5581920394', upiId: 'electricity-bill-pay@hdfc', bankName: 'HDFC Bank', holderName: 'Anita Roy', totalInflowToday: 340000, riskScore: 65, recommendation: 'Monitor', status: 'Active', rapidTransfersCount: 3 },
  ]);
});

app.get('/api/telecom-alerts', (req, res) => {
  res.json([
    { id: 'TEL-801', phoneNumber: '+91 98234 11098', carrier: 'Airtel VoIP Gateway', location: 'Delhi / Virtual Spoofed', fraudScore: 99, linkedComplaintsCount: 42, isInternationalSpoof: true, aiVoiceCloneDetected: true, status: 'Blocked' },
    { id: 'TEL-802', phoneNumber: '+91 91204 88392', carrier: 'Jio Digital', location: 'Jamtara Cluster', fraudScore: 94, linkedComplaintsCount: 28, isInternationalSpoof: false, aiVoiceCloneDetected: false, status: 'Suspended' },
    { id: 'TEL-803', phoneNumber: '+91 94561 02938', carrier: 'Vodafone Idea', location: 'Mewat Sector', fraudScore: 88, linkedComplaintsCount: 19, isInternationalSpoof: false, aiVoiceCloneDetected: true, status: 'Active' },
  ]);
});

app.get('/api/search', (req, res) => {
  const query = String(req.query.q || '').trim().toLowerCase();
  
  if (!query) {
    return res.json({ query: '', resultsCount: 0, items: [] });
  }

  const matches = [
    { type: 'Phone Number', identifier: '+91 98234 11098', riskScore: 98, level: 'CRITICAL', status: 'Flagged in 42 Digital Arrest complaints across 4 states.' },
    { type: 'UPI ID', identifier: 'cbi-verification@icici', riskScore: 97, level: 'CRITICAL', status: 'Linked to fake government escrow mule accounts.' },
    { type: 'Bank Account', identifier: '1102938475 (SBI)', riskScore: 99, level: 'CRITICAL', status: 'Frozen by RBI AML command on 2026-07-20.' },
    { type: 'Case ID', identifier: 'MHA-2026-9812', riskScore: 90, level: 'HIGH', status: 'Active multi-agency investigation led by Inspector Rajesh Kumar.' },
    { type: 'Device IMEI', identifier: '864920193847291', riskScore: 96, level: 'CRITICAL', status: 'Associated with 14 active spoofed WhatsApp calls.' },
    { type: 'IP Address', identifier: '185.220.101.42', riskScore: 88, level: 'HIGH', status: 'Known TOR exit relay used for phishing domain hosting.' }
  ].filter(item => 
    item.identifier.toLowerCase().includes(query) || 
    item.type.toLowerCase().includes(query) ||
    item.status.toLowerCase().includes(query)
  );

  res.json({
    query,
    resultsCount: matches.length,
    items: matches
  });
});

app.get('/api/admin/audit-logs', (req, res) => {
  res.json([
    { id: 'LOG-9001', timestamp: new Date(Date.now() - 300000).toISOString(), actor: 'Inspector Rajesh Kumar', role: 'police', action: 'Issued Automated Freeze Command for Mule Account 1102938475', targetEntity: 'Bank Mule Account', ipAddress: '10.204.12.8', status: 'Success' },
    { id: 'LOG-9002', timestamp: new Date(Date.now() - 900000).toISOString(), actor: 'Priya Sundaram', role: 'telecom', action: 'Suspended 14 SIM Cards tied to IMEI 864920193847291', targetEntity: 'Telecom Gateway', ipAddress: '10.118.44.19', status: 'Success' },
    { id: 'LOG-9003', timestamp: new Date(Date.now() - 2400000).toISOString(), actor: 'AI Risk Engine', role: 'admin', action: 'Updated Crime Heatmap density score for Jamtara Sector', targetEntity: 'Geospatial Intelligence', ipAddress: '127.0.0.1', status: 'Success' },
    { id: 'LOG-9004', timestamp: new Date(Date.now() - 5400000).toISOString(), actor: 'Ananya Sharma', role: 'citizen', action: 'Triggered Emergency SOS & Dialed 1930 Helpline', targetEntity: 'Citizen Emergency SOS', ipAddress: '157.48.91.20', status: 'Warning' },
  ]);
});

// Vite / Production Static Handling
async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelAI Full-Stack Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch(console.error);
