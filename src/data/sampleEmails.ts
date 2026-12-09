import type { OrganizationContext, SampleEmailPreset } from '../types/triage.ts';

export const DEFAULT_ORGANIZATION_CONTEXT: OrganizationContext = {
  companyDomain: 'acmecorp.com',
  targetDepartment: 'Finance',
  vipExecutives: [
    { id: 'vip-1', name: 'Elena Vance', title: 'Chief Executive Officer (CEO)' },
    { id: 'vip-2', name: 'Marcus Chen', title: 'Chief Financial Officer (CFO)' },
    { id: 'vip-3', name: 'Priya Nair', title: 'VP of Human Resources' },
    { id: 'vip-4', name: 'David Morales', title: 'Chief Information Security Officer (CISO)' },
  ],
};

export const SAMPLE_EMAIL_PRESETS: SampleEmailPreset[] = [
  {
    id: 'cred-harvest',
    name: 'Credential Harvesting',
    category: 'Malicious Phishing',
    shortDescription: 'SSO password expiry lure with lookalike domain, open redirect, and SPF/DMARC failure',
    fileName: 'sso-expiry-alert.eml',
    targetDepartment: 'IT',
    headers: `Delivered-To: j.miller@acmecorp.com
Received: by 2002:a05:6402:140a:0:0:0:0 with SMTP id g10csp1829412edv;
        Sat, 5 Dec 2026 06:14:22 -0800 (PST)
Received: from mail-relay-04.eu-west-hosted.ru (mail-relay-04.eu-west-hosted.ru. [185.220.101.47])
        by mx.acmecorp.com with ESMTPS id k14si9821412wrc.41.2026.12.05.06.14.21
        for <j.miller@acmecorp.com>;
        Sat, 05 Dec 2026 06:14:22 -0800 (PST)
Return-Path: <bounce-auth@acmecorp-sso-verify.support>
Received-SPF: fail (mx.acmecorp.com: domain of bounce-auth@acmecorp-sso-verify.support does not designate 185.220.101.47 as permitted sender) client-ip=185.220.101.47;
Authentication-Results: mx.acmecorp.com;
       spf=fail (mx.acmecorp.com: domain of bounce-auth@acmecorp-sso-verify.support does not designate 185.220.101.47 as permitted sender) smtp.mailfrom=bounce-auth@acmecorp-sso-verify.support;
       dkim=none (message not signed);
       dmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=acmecorp.com
From: "AcmeCorp IT Identity Service" <it-security@acmecorp.com>
Reply-To: "Identity Desk" <support@acmecorp-sso-verify.support>
To: j.miller@acmecorp.com
Subject: [Action Required] Your AcmeCorp Microsoft 365 Password Expires in 2 Hours
Date: Sat, 05 Dec 2026 14:14:18 +0000
Message-ID: <20261205141418.99381.mailer@acmecorp-sso-verify.support>
X-Originating-IP: [185.220.101.47]
MIME-Version: 1.0
Content-Type: text/html; charset="UTF-8"`,
    body: `<html>
<body style="font-family: Segoe UI, Arial, sans-serif; color: #1f2937;">
  <div style="max-width: 600px; margin: 0 auto; border: 1px solid #e5e7eb; padding: 24px;">
    <h2 style="color: #0f172a;">AcmeCorp Identity &amp; Access Security Notice</h2>
    <p>Hello Jordan,</p>
    <p>Our mandatory Q4 security policy requires you to re-validate your <strong>AcmeCorp SSO &amp; Microsoft 365</strong> credentials before <strong>5:00 PM UTC today</strong>.</p>
    <p>Failure to confirm your current password will result in immediate mailbox suspension and VPN token revocation.</p>
    <p style="margin: 24px 0;">
      <a href="https://login.acmecorp-sso-verify.support/oauth2/authorize?redirect=https://portal-sync.cdn-auth-gateway.xyz/m365/login?user=j.miller@acmecorp.com"
         style="background: #0078d4; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 4px;">
        Keep Same Password &amp; Verify Session
      </a>
    </p>
    <p style="font-size: 12px; color: #6b7280;">
      Backup verification portal: http://185.220.101.47/auth/sso-keepalive?uid=98412<br/>
      AcmeCorp IT Operations · Do not forward this automated security message.
    </p>
  </div>
</body>
</html>`,
  },
  {
    id: 'ceo-bec',
    name: 'CEO Gift-Card BEC',
    category: 'Business Email Compromise',
    shortDescription: 'Executive impersonation of CEO Elena Vance requesting urgent Apple gift cards from Finance',
    fileName: 'urgent-ceo-request.eml',
    targetDepartment: 'Finance',
    headers: `Delivered-To: s.patel@acmecorp.com
Received: by 2002:a17:902:c482:0:0:0:0 with SMTP id x2csp551290plg;
        Sat, 5 Dec 2026 07:02:11 -0800 (PST)
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])
        by mx.acmecorp.com with ESMTPS id r18si4182201pfn.12.2026.12.05.07.02.10
        for <s.patel@acmecorp.com>;
        Sat, 05 Dec 2026 07:02:11 -0800 (PST)
Return-Path: <elena.vance.exec.office2026@gmail.com>
Received-SPF: pass (mx.acmecorp.com: domain of elena.vance.exec.office2026@gmail.com designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;
Authentication-Results: mx.acmecorp.com;
       spf=pass smtp.mailfrom=elena.vance.exec.office2026@gmail.com;
       dkim=pass header.i=@gmail.com header.s=20230601 header.b=kL9pQ2xM;
       dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com
From: "Elena Vance" <elena.vance.exec.office2026@gmail.com>
Reply-To: "Elena Vance" <elena.vance.private.desk@protonmail.com>
To: s.patel@acmecorp.com
Subject: Quick confidential favor before board call
Date: Sat, 05 Dec 2026 15:02:05 +0000
Message-ID: <CAJq9z8mK2x0nB7vR1@mail.gmail.com>
X-Mailer: iPhone Mail (22A3354)
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"`,
    body: `Hi Sam,

Are you at your desk right now? I'm tied up in an investor briefing and can't take phone calls, so please reply by email only.

I need you to discreetly pick up 10x $500 Apple Gift Cards ($5,000 total) for client appreciation bonuses before our 4 PM announcement. Please expense it under Q4 Executive Marketing—Marcus already signed off verbally and I'll approve the reimbursement voucher right after my flight lands.

Once you purchase them, scratch off the backs and send clear photos of the redemption codes straight to this email so I can distribute them immediately. Keep this confidential until the announcement goes live.

Thanks,
Elena Vance
Chief Executive Officer | AcmeCorp
Sent from my iPhone`,
  },
  {
    id: 'legit-vendor',
    name: 'Legitimate Vendor Email',
    category: 'Benign (3rd-Party ESP Calibration)',
    shortDescription: 'Authenticated Stripe billing receipt routed via SendGrid to verify false-positive calibration',
    fileName: 'stripe-invoice-receipt.eml',
    targetDepartment: 'Finance',
    headers: `Delivered-To: ap-billing@acmecorp.com
Received: by 2002:a05:6870:4902:0:0:0:0 with SMTP id d2csp2198341oae;
        Sat, 5 Dec 2026 05:30:14 -0800 (PST)
Received: from o4.ptr8192.stripe.com (o4.ptr8192.stripe.com. [167.89.106.42])
        by mx.acmecorp.com with ESMTPS id t7si6612093otb.84.2026.12.05.05.30.13
        for <ap-billing@acmecorp.com>;
        Sat, 05 Dec 2026 05:30:14 -0800 (PST)
Return-Path: <bounces+1492817-8c2f-ap-billing=acmecorp.com@em8192.sendgrid.net>
Received-SPF: pass (mx.acmecorp.com: domain of bounces+1492817-8c2f-ap-billing=acmecorp.com@em8192.sendgrid.net designates 167.89.106.42 as permitted sender) client-ip=167.89.106.42;
Authentication-Results: mx.acmecorp.com;
       spf=pass smtp.mailfrom=em8192.sendgrid.net;
       dkim=pass header.i=@stripe.com header.s=s1 header.b=mQ7vR9wT;
       dkim=pass header.i=@sendgrid.info header.s=smtpapi header.b=zP3cN1aK;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=stripe.com
From: "Stripe Billing" <invoice+statements@stripe.com>
Reply-To: support@stripe.com
To: ap-billing@acmecorp.com
Subject: Your Stripe invoice #INV-2026-11842 is paid ($1,240.00)
Date: Sat, 05 Dec 2026 13:30:09 +0000
Message-ID: <inv-2026-11842-acmecorp@stripe.com>
List-Unsubscribe: <mailto:unsubscribe@stripe.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"`,
    body: `Hello AcmeCorp Accounts Payable,

Thank you for your payment. Your monthly Stripe Billing invoice has been processed automatically using your corporate card ending in 4242.

Invoice Number: INV-2026-11842
Billing Period: Nov 5, 2026 – Dec 5, 2026
Amount Paid: $1,240.00 USD
Status: Paid in Full (no action required)

You can review your full invoice PDF and tax breakdown anytime inside your organization's Stripe Dashboard at https://dashboard.stripe.com/settings/billing/portal

If you have questions about this charge, please contact your account team or visit https://support.stripe.com

Regards,
Stripe Billing Operations`,
  },
];
