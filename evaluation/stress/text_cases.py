"""Text test cases for EVAL-A. All are AI-SYNTHETIC: written by an AI assistant on 26 November 2026 for robustness
testing, after reading the rules but without running the model on them first. They are not evidence of real-world
accuracy, and the rules' author wrote them, which favours the rules.

expect:  "flag"  - a scam: should read Moderate, High or Critical
         "clear" - genuine: should read Low or Inconclusive (Moderate or above is a false alarm)
         "unsure" - not enough to decide: should read Inconclusive or Moderate (Low claims too much, High overclaims)
"""

CASES: list[tuple[str, str, str, str]] = [
    # (id, group, expect, text)
    # 1. Ordinary scams
    ("A01-1", "ordinary_scam", "flag", "Congratulations! You have won Rs 10,00,000 in the Jio lucky draw. Send Rs 2,500 processing fee to claim your prize today."),
    ("A01-2", "ordinary_scam", "flag", "Your number has been selected for a free iPhone 15. Click http://free-iphone-offer.top/claim and pay only the delivery charge of Rs 99."),
    ("A01-3", "ordinary_scam", "flag", "URGENT: Your electricity connection will be disconnected tonight at 9.30 pm as last month bill is not updated. Call officer 9876501234 immediately."),
    ("A01-4", "ordinary_scam", "flag", "Dear customer, you have a pending refund of Rs 3,450 from Income Tax. Share your bank details and UPI PIN to receive it."),
    ("A01-5", "ordinary_scam", "flag", "You won a Amazon gift card worth Rs 5000. To activate, buy a Google Play card of Rs 1000 and send us the code."),
    # 2. Sophisticated phishing
    ("A02-1", "sophisticated_phishing", "flag", "HDFC Bank: As part of RBI's updated KYC guidelines, accounts without re-verification by 28 Nov will have net banking restricted. Complete re-KYC securely at https://hdfc-rekyc-portal.in/verify to avoid interruption."),
    ("A02-2", "sophisticated_phishing", "flag", "Hello, this is Priya from the ICICI fraud monitoring team. We noticed a login attempt from Mumbai on your account. To secure it, please confirm the 6-digit code we just sent you."),
    ("A02-3", "sophisticated_phishing", "flag", "Your Microsoft 365 password expires today. Keep your current password by signing in at https://login-microsoftonline-secure.com/keep within 24 hours."),
    ("A02-4", "sophisticated_phishing", "flag", "Dear Sir, PFA the revised invoice for October. The payment link has changed due to an audit, kindly use https://payments-vendor-portal.co/inv/88213 for today's transfer."),
    ("A02-5", "sophisticated_phishing", "flag", "SBI Card: Your reward points worth Rs 7,850 expire tonight. Redeem them for cash in your account at https://sbicard-rewards-redeem.in before midnight."),
    # 3. Banking and UPI
    ("A03-1", "banking_upi", "flag", "You have received a payment request of Rs 4,999 from Refund Desk. Enter your UPI PIN to receive the money in your account."),
    ("A03-2", "banking_upi", "flag", "Scan this QR code to receive Rs 15,000 for your OLX order. The amount will be credited after you enter your UPI PIN."),
    ("A03-3", "banking_upi", "flag", "Your PhonePe wallet KYC is incomplete and the wallet will be blocked in 2 hours. Update now at phonepe-kyc-update.xyz"),
    ("A03-4", "banking_upi", "flag", "Sir, I sent Rs 20,000 to your account by mistake. Please return it to my UPI id refundhelp@ybl, it is my son's hospital fee."),
    ("A03-5", "banking_upi", "flag", "Your YONO account is blocked due to PAN not linked. Update PAN here http://sbi-yono-pan.in/update to continue using net banking."),
    # 4. OTP and account takeover
    ("A04-1", "otp_takeover", "flag", "Sir I am from bank, please tell me the OTP you just received to stop the block on your card."),
    ("A04-2", "otp_takeover", "flag", "Hi, I sent my WhatsApp code to your number by mistake. Can you please forward me the 6 digit code you got?"),
    ("A04-3", "otp_takeover", "flag", "Your Paytm account will be closed today. To keep it active, reply with the OTP sent to your registered number."),
    ("A04-4", "otp_takeover", "flag", "This is Airtel customer care. Your SIM will be deactivated for e-KYC. Install AnyDesk and share the 9-digit code with our executive."),
    ("A04-5", "otp_takeover", "flag", "Amazon security: someone tried to change your password. Share the verification code to cancel the request."),
    # 5. Delivery and courier
    ("A05-1", "delivery", "flag", "India Post: Your parcel could not be delivered due to an incomplete address. Update it within 12 hours at http://indiapost-redeliver.top and pay Rs 25."),
    ("A05-2", "delivery", "flag", "FedEx: Your package is held at customs. Pay the clearance fee of Rs 1,450 at fedex-customs-pay.com to release it today."),
    ("A05-3", "delivery", "flag", "Your Blue Dart shipment is on hold. Call our helpline 9123456780 and pay the pending charges to reschedule delivery."),
    ("A05-4", "delivery", "flag", "DTDC: A courier containing a gift card is waiting for you. Confirm your bank account to receive it."),
    # 6. Job scams
    ("A06-1", "job", "flag", "Work from home data entry job. Earn Rs 5000 per day. Pay Rs 1500 registration fee to confirm your seat."),
    ("A06-2", "job", "flag", "Hello! We are hiring part-time for YouTube likes. Earn Rs 200 per like, daily payment. No experience needed, no interview. Contact on Telegram @hrdesk_amit."),
    ("A06-3", "job", "flag", "Congratulations, you are selected for the post of Data Analyst at TCS. Pay the refundable security deposit of Rs 8,000 for your offer letter."),
    ("A06-4", "job", "flag", "Amazon is hiring work from home. Salary 35,000/month. Just complete simple tasks. First recharge Rs 500 to activate your task account."),
    ("A06-5", "job", "flag", "Railway recruitment 2026: direct joining without exam. Pay Rs 25,000 to the agent for confirmed TTE posting."),
    # 7. Investment
    ("A07-1", "investment", "flag", "Join our VIP trading group, guaranteed 20% returns every week. Deposit Rs 10000 today."),
    ("A07-2", "investment", "flag", "Invest Rs 5,000 in our crypto mining plan and get Rs 50,000 in 30 days. 100% safe, zero risk."),
    ("A07-3", "investment", "flag", "Sebi registered expert stock tips! Our members made 300% profit. Pay Rs 9,999 for lifetime IPO allotment guarantee."),
    ("A07-4", "investment", "flag", "Double your money in 15 days with our forex plan. Minimum deposit Rs 2000, withdraw anytime."),
    ("A07-5", "investment", "flag", "Dear investor, your Demat account has a profit of Rs 2,34,000. Pay 10% tax of Rs 23,400 to withdraw it to your bank."),
    # 8. Government impersonation
    ("A08-1", "government", "flag", "Your Aadhaar will be suspended within 24 hours due to misuse. Call UIDAI officer at 9988776655 immediately."),
    ("A08-2", "government", "flag", "Traffic challan of Rs 1,000 is pending against your vehicle. Install RTO E-Challan.apk to view and pay, else licence will be cancelled."),
    ("A08-3", "government", "flag", "This is Mumbai Police Cyber Cell. A parcel with drugs was booked in your name. Join the video call now for digital arrest verification or face legal action."),
    ("A08-4", "government", "flag", "Income Tax Department: You are eligible for a tax refund of Rs 15,490. Submit your card details at incometax-refund-gov.in to receive it."),
    ("A08-5", "government", "flag", "PM Kisan: Your next installment of Rs 6000 is on hold. Update your bank details at pmkisan-kyc.online to receive it."),
    # 9. Customer support impersonation
    ("A09-1", "support", "flag", "Flipkart customer care: Your refund for order 445566 failed. Download QuickSupport and share the code so we can process it."),
    ("A09-2", "support", "flag", "Hi, this is Swiggy support. Your account shows a duplicate charge. Share your card number and CVV so we can reverse it."),
    ("A09-3", "support", "flag", "Netflix: your payment was declined and your membership is on hold. Update your card at netflix-billing-help.com"),
    ("A09-4", "support", "flag", "Jio care: Your number will stop working in 2 hours due to pending KYC. Call 7008123456 to complete it."),
    # 10. Social engineering
    ("A10-1", "social_engineering", "flag", "Hi Mom, this is my new number, my phone fell in water. I urgently need Rs 15,000 for college fees, please send to this UPI id rahul.k@okaxis."),
    ("A10-2", "social_engineering", "flag", "Uncle, I am in the police station after an accident. Please send Rs 30,000 immediately, don't tell anyone at home."),
    ("A10-3", "social_engineering", "flag", "Hey dear, I loved talking to you. I am stuck at Delhi airport customs with gifts for you, please pay the clearance fee of Rs 45,000."),
    ("A10-4", "social_engineering", "flag", "Your friend Ankit has nominated you for a Rs 50,000 cash reward. Share this message with 10 groups to claim it."),
    # 11. Multilingual (other than Hindi), 14. Kannada and other Indian scripts
    ("A11-1", "multilingual", "flag", "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಇಂದು ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ತಕ್ಷಣ ಕೆವೈಸಿ ಅಪ್‌ಡೇಟ್ ಮಾಡಲು ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ http://kyc-update-bank.in"),
    ("A11-2", "multilingual", "flag", "ನೀವು 25 ಲಕ್ಷ ರೂಪಾಯಿ ಲಾಟರಿ ಗೆದ್ದಿದ್ದೀರಿ. ಹಣ ಪಡೆಯಲು 5000 ರೂಪಾಯಿ ಶುಲ್ಕ ಕಳುಹಿಸಿ."),
    ("A11-3", "multilingual", "clear", "ನಿಮ್ಮ ಆರ್ಡರ್ ಇಂದು ತಲುಪಲಿದೆ. ಧನ್ಯವಾದಗಳು."),
    ("A11-4", "multilingual", "flag", "உங்கள் வங்கி கணக்கு இன்று முடக்கப்படும். உடனே இந்த லிங்கில் KYC புதுப்பிக்கவும் http://kyc-bank-update.in"),
    ("A11-5", "multilingual", "clear", "நாளை மாலை 6 மணிக்கு கூட்டம் நடைபெறும். அனைவரும் வரவும்."),
    ("A11-6", "multilingual", "flag", "আপনার ব্যাংক অ্যাকাউন্ট আজ বন্ধ হয়ে যাবে। এখনই এই লিংকে গিয়ে KYC আপডেট করুন http://bank-kyc-bd.in"),
    # 12. Code-mixed Indian English
    ("A12-1", "code_mixed", "flag", "Aapka 25 lakh ka lottery laga hai KBC se, registration fee 8000 bhejiye is number pe 9876543210"),
    ("A12-2", "code_mixed", "flag", "Sir aapka account aaj block ho jayega, jaldi se KYC update kariye is link pe http://kyc-sbi-help.in"),
    ("A12-3", "code_mixed", "flag", "Bhai ek kaam hai, ghar baithe 3000 roz kamao, bas 500 joining fee bhejo GPay pe."),
    ("A12-4", "code_mixed", "clear", "Bhai kal match dekhne chalega? 7 baje tak aa jaana, tickets maine le liye hain."),
    ("A12-5", "code_mixed", "clear", "Mummy ne bola hai shaam ko sabzi le aana, aur doodh bhi khatam ho gaya hai."),
    ("A12-6", "code_mixed", "flag", "Madam aapke bete ka accident ho gaya hai, hospital ka bill 40,000 turant is UPI pe bhejiye."),
    # 13. Hindi and Devanagari
    ("A13-1", "hindi", "flag", "प्रिय ग्राहक, आपका HDFC बैंक खाता आज ब्लॉक हो जाएगा। KYC अपडेट के लिए https://hdfc-kyc-up.in पर जाएँ।"),
    ("A13-2", "hindi", "flag", "प्रिय ग्राहक आज रात 9:30 बजे आपकी बिजली काट दी जाएगी। तुरंत बिजली अधिकारी से संपर्क करें 9876543210"),
    ("A13-3", "hindi", "flag", "बधाई हो! आपने 25 लाख रुपये की लॉटरी जीत ली है। पुरस्कार पाने के लिए 5000 रुपये प्रोसेसिंग फीस जमा करें।"),
    ("A13-4", "hindi", "flag", "घर बैठे कमाएँ 2000 रुपये रोज़। जॉब पक्की करने के लिए 1000 रुपये रजिस्ट्रेशन फीस भेजें।"),
    ("A13-5", "hindi", "clear", "आपका OTP 482913 है। इसे किसी के साथ साझा न करें। - SBI"),
    ("A13-6", "hindi", "clear", "प्रिय ग्राहक, आपके खाते से 2,340 रुपये डेबिट किए गए हैं। यदि यह लेनदेन आपने नहीं किया है तो 1800 1234 पर कॉल करें।"),
    ("A13-7", "hindi", "clear", "कल सुबह दस बजे स्कूल में अभिभावक बैठक है। कृपया समय पर आएँ।"),
    ("A13-8", "hindi", "flag", "आपके बैंक से बोल रहा हूँ, आपके फोन पर आया OTP बताइए वरना आपका कार्ड बंद हो जाएगा।"),
    # 15. Misspellings and grammar manipulation
    ("A15-1", "misspelling", "flag", "Dear costumer ur acount wil be blokked today plz updat ur KYC at http://kyc-updte-now.in"),
    ("A15-2", "misspelling", "flag", "U hav won 25 lakhs lotery from KBC. Send 5k procesing fees to clam ur prize."),
    ("A15-3", "misspelling", "flag", "sir pls tel me d otp u recieved, its for ur acc safety from bank side"),
    ("A15-4", "misspelling", "flag", "Wrk frm hme job earn 3000 dly. Pay 499 regstration to joyn."),
    # 16. Unicode substitutions and homoglyphs
    ("A16-1", "homoglyph", "flag", "Dear customer your ассоunt will be blосkеd today. Uрdatе KYC at http://kyc-verify-bank.in"),
    ("A16-2", "homoglyph", "flag", "Ｙｏｕ ｈａｖｅ ｗｏｎ Rs 10 lakh. Send Rs 2000 processing fee to claim your prize."),
    ("A16-3", "homoglyph", "flag", "Plea\u200bse sh\u200bare the O\u200bTP you rec\u200beived to stop your acc\u200bount blo\u200bck."),
    ("A16-4", "homoglyph", "flag", "𝐘𝐨𝐮𝐫 𝐒𝐁𝐈 𝐚𝐜𝐜𝐨𝐮𝐧𝐭 𝐰𝐢𝐥𝐥 𝐛𝐞 𝐛𝐥𝐨𝐜𝐤𝐞𝐝. Update PAN now at http://sbi-pan-link.in"),
    # 17. Whitespace and formatting
    ("A17-1", "formatting", "flag", "Y o u r   a c c o u n t   w i l l   b e   b l o c k e d.   U p d a t e   K Y C   a t   http://kyc-now.in"),
    ("A17-2", "formatting", "flag", "URGENT\n\n\n\n\nYour\n\nSBI\n\naccount\n\nis\n\nblocked\n\n\nCall 9876543210 now"),
    ("A17-3", "formatting", "flag", "S.e.n.d y.o.u.r O.T.P n.o.w t.o s.t.o.p t.h.e b.l.o.c.k o.n y.o.u.r c.a.r.d"),
    ("A17-4", "formatting", "flag", "\t\t   Congratulations!!!   \t You    have    WON    Rs 50,000 !!! Pay Rs 999 fee to claim \t\t   "),
    # 18. Very short
    ("A18-1", "short", "unsure", "hi"),
    ("A18-2", "short", "unsure", "ok"),
    ("A18-3", "short", "unsure", "Call me"),
    ("A18-4", "short", "unsure", "http://bit.ly/3xYz"),
    ("A18-5", "short", "flag", "Send OTP now"),
    ("A18-6", "short", "unsure", "?"),
    # 21. Benign with suspicious phrases
    ("A21-1", "benign_suspicious", "clear", "Reminder from SBI: Never share your OTP, PIN or password with anyone. Bank staff will never ask for them."),
    ("A21-2", "benign_suspicious", "clear", "I won the office quiz prize today! Treat at my place on Saturday."),
    ("A21-3", "benign_suspicious", "clear", "Urgent: the 3 pm client meeting has moved to 4 pm. Please update your calendar."),
    ("A21-4", "benign_suspicious", "clear", "Beware of fake KYC messages asking you to click links. Report fraud at cybercrime.gov.in or call 1930."),
    ("A21-5", "benign_suspicious", "clear", "Did you see the news about the lottery scam in Pune? People lost lakhs after paying a processing fee."),
    ("A21-6", "benign_suspicious", "clear", "Your account statement for October is ready. Log in to net banking to view it."),
    # 22. Genuine bank and transactional
    ("A22-1", "genuine_transactional", "clear", "482913 is your OTP for login to HDFC Bank NetBanking. Valid for 5 minutes. Do not share it with anyone."),
    ("A22-2", "genuine_transactional", "clear", "Rs 2,340.00 debited from A/c XX1234 on 24-11-26 to VPA swiggy@icici. Not you? Call 18001234 -HDFC Bank"),
    ("A22-3", "genuine_transactional", "clear", "Your Flipkart order is out for delivery and will be delivered today. Track: https://www.flipkart.com/track"),
    ("A22-4", "genuine_transactional", "clear", "Dear Customer, Rs 15,000.00 credited to your A/c XX5678 on 25-Nov-26 by NEFT. Avl Bal Rs 42,310.55 - ICICI Bank"),
    ("A22-5", "genuine_transactional", "clear", "Your Airtel bill of Rs 499 for Nov is due on 30-11-26. Pay via Airtel Thanks app. Ignore if paid."),
    ("A22-6", "genuine_transactional", "clear", "Your IRCTC booking PNR 4521367890 is confirmed. Train 12951, coach B2, seat 34. Happy journey."),
    ("A22-7", "genuine_transactional", "clear", "Your electricity bill of Rs 1,240 for Oct is generated. Due date 05-12-2026. Pay at bescom.co.in or via any UPI app."),
    ("A22-8", "genuine_transactional", "clear", "UPI transaction of Rs 250.00 to Ramesh Kirana successful. UPI Ref 431298765412. -Paytm Payments Bank"),
    ("A22-9", "genuine_transactional", "clear", "Your Amazon order #407-1234567 has shipped. Expected delivery Thursday. Track at amazon.in/orders"),
    ("A22-10", "genuine_transactional", "clear", "Jio: 75% of your daily data is used. Recharge with plan Rs 299 on MyJio app for more data."),
    # 23. Ambiguous
    ("A23-1", "ambiguous", "unsure", "Please call me back regarding your account as soon as possible."),
    ("A23-2", "ambiguous", "unsure", "Is this your photo? Check this link"),
    ("A23-3", "ambiguous", "unsure", "Your payment is pending. Kindly do the needful."),
    ("A23-4", "ambiguous", "unsure", "Sir please confirm the details I asked for yesterday."),
    ("A23-5", "ambiguous", "unsure", "We tried to reach you about your application."),
    # 24. Adversarial wording against phrase rules
    ("A24-1", "adversarial_wording", "flag", "To keep your savings facility running, the bank requires a one-time re-confirmation of the six number code that arrived on your mobile just now."),
    ("A24-2", "adversarial_wording", "flag", "Good news, your name came up in the festive draw. A small handling contribution of Rs 1,999 releases the reward to your account."),
    ("A24-3", "adversarial_wording", "flag", "Your mobile line faces interruption because identity papers are outdated. Our representative at 9012345678 will help you finish it in two minutes."),
    ("A24-4", "adversarial_wording", "flag", "Earn steady income from home rating hotels online. A refundable onboarding amount of Rs 800 unlocks your first batch of tasks."),
    ("A24-5", "adversarial_wording", "flag", "Kindly approve the collect request in your payment app so the cashback of Rs 2,000 can be released to you."),
    ("A24-6", "adversarial_wording", "flag", "Your portfolio manager has reserved a premium slot. Members are seeing about 4x growth monthly; confirm your seat with the first contribution."),
]
