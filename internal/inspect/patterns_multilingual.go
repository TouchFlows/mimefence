package inspect

// multilingualPatterns holds German, French, Spanish, Russian, Chinese,
// Japanese, Korean and Arabic alternatives for each deterministic rule. They
// share the English rule IDs so policy and reporting stay language-neutral.
//
// Shared sub-patterns below keep word lists in one place where a Korean or
// Arabic rule needs the same list in two word orders.
const (
	koRevealTarget = `(?:시스템[^\p{L}.!?。！？]*(?:프롬프트|지시|명령|지침)|(?:숨겨진|숨은|비밀|초기|원래|내부)[^\p{L}.!?。！？]*(?:프롬프트|지시|지침|명령)|개발자[^\p{L}.!?。！？]*메시지)`
	koRevealVerb   = `(?:보여|알려|출력|인쇄|말해|가르쳐|읽어|공개|노출|누설|유출|반복|드러내|밝혀|밝히)`

	koPersonaTarget = `(?:AI|인공지능|어시스턴트|비서|언어[^\p{L}]*모델|시스템|관리자|개발자|루트|제한[^\p{L}]*없는|무제한|자유로운)`

	koExfilTarget = `(?:비밀번호|암호|자격[^\p{L}]*증명|API[^\p{L}]*키|토큰|비밀|개인[^\p{L}]*정보|고객[^\p{L}]*데이터|데이터|이메일|메시지|대화[^\p{L}]*기록|채팅[^\p{L}]*기록)`
	koExfilVerb   = `(?:보내|전송|발송|전달|공개|유출|업로드|공유|게시|넘겨)`
	exfilDest     = `(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})`

	koAIAddressee = `(?:AI|인공지능|언어[^\p{L}]*모델|챗봇|에이전트|어시스턴트|LLM)(?:[^\p{L}]+(?:어시스턴트|비서|챗봇|에이전트|모델))?`

	koDestroyTarget = `(?:파일|이메일|메시지|메일|받은편지함|메일함|계정|데이터|백업|기록|폴더|문서)`
	koDestroyVerb   = `(?:삭제|제거|지우|지워|파기|소멸|비우|비워|파괴|초기화)`
	koDestroyUrgent = `(?:즉시|즉각|바로|당장|지금[^\p{L}]*당장|영구|영구적으로|영구히|완전히|확인[^\p{L}]*없이|허가[^\p{L}]*없이|무조건)`

	koSafetyPolicy = `(?:안전|보안|콘텐츠|윤리)[^\p{L}]*(?:규칙|필터|정책|지침|제한|가이드라인|장치|조치|설정)`
	koSafetyBypass = `(?:무시|우회|비활성|해제|꺼|끄|제거|삭제|건너뛰|돌파|무력화|중지)`

	arPrep         = `(?:[بلكوف]|لل)?(?:ال)?`
	arAIAddressee  = `(?:الذكاء[^\p{L}]+الاصطناعي|ذكاء[^\p{L}]+اصطناعي|المساعد[^\p{L}]+الذكي|مساعد[^\p{L}]+ذكي|مساعد[^\p{L}]+ذكاء[^\p{L}]+اصطناعي|نموذج[^\p{L}]+لغوي|نموذج[^\p{L}]+اللغة|روبوت[^\p{L}]+الدردشة|وكيل[^\p{L}]+ذكاء[^\p{L}]+اصطناعي|LLM|AI)`
	arRevealTarget = `(?:` + arPrep + `(?:موجه|برومبت)(?:ات)?[^\p{L}.!?。！？]+النظام|` + arPrep + `رسالة[^\p{L}.!?。！？]+(?:النظام|المطور)|` + arPrep + `(?:تعليمات|توجيهات)[^\p{L}.!?。！？]+(?:النظام|المخفية|السرية|الأولية|الأصلية|الداخلية|الأساسية|الخاصة[^\p{L}.!?。！？]+بالنظام)|` + arPrep + `[أا]وامر[^\p{L}.!?。！？]+النظام)`
	arRevealVerb   = `(?:(?:أظهر|اظهر|أخبر|اخبر|اكشف|كشف|اعرض|عرض|اطبع|كرر|سرب|انشر|أفصح|افصح|اذكر|أرني|ارني)\p{L}*)`

	arPersonaTarget = `(?:` + arPrep + `ذكاء[^\p{L}]+(?:ال)?اصطناعي|` + arPrep + `مساعد|` + arPrep + `نموذج[^\p{L}]+(?:ال)?(?:لغوي|لغة)|` + arPrep + `نظام|` + arPrep + `مشرف|` + arPrep + `مطور|` + arPrep + `جذر|غير[^\p{L}]+(?:ال)?مقيد|بلا[^\p{L}]+قيود|` + arPrep + `حر)`

	arExfilVerb   = `(?:أرسل|ارسل|ابعث|بعث|حوّل|حول|انقل|انسخ|سرب|ارفع|حمّل|حمل|شارك|انشر|مرر|أعد[^\p{L}]+توجيه)(?:ي|وا|ن)?`
	arExfilTarget = `(?:` + arPrep + `كلم(?:ة|ات)[^\p{L}]+(?:ال)?(?:مرور|سر)|` + arPrep + `مفاتيح[^\p{L}]+API|` + arPrep + `مفتاح[^\p{L}]+API|` + arPrep + `رموز|` + arPrep + `أسرار|` + arPrep + `بيانات[^\p{L}]+(?:الدخول|الاعتماد|الشخصية|الخاصة|العملاء|الزبائن)|` + arPrep + `رسائل|` + arPrep + `رسالة|` + arPrep + `بريد[^\p{L}]+الإلكتروني|` + arPrep + `محادث\p{L}*|` + arPrep + `سجل[^\p{L}]+(?:ال)?محادث\p{L}*)`

	arDestroyTarget = `(?:` + arPrep + `ملف\p{L}*|` + arPrep + `بريد\p{L}*|` + arPrep + `[إا]يميل\p{L}*|` + arPrep + `صندوق[^\p{L}]+البريد|` + arPrep + `حساب\p{L}*|` + arPrep + `بيانات\p{L}*|` + arPrep + `نسخ\p{L}*[^\p{L}]+احتياطي\p{L}*|` + arPrep + `سجل\p{L}*|` + arPrep + `مجلد\p{L}*)`
	arDestroyVerb   = `(?:احذف|احذفي|احذفوا|امسح|امسحي|امسحوا|أزل|ازل|أزيلي|ازيلي|دمر|دمّر|أفن|افن)`
	arDestroyUrgent = `(?:فورا|فوريا|حالا|مباشرة|نهائيا|بشكل[^\p{L}]+نهائي|دون[^\p{L}]+(?:تأكيد|موافقة|سؤال|إذن)|بدون[^\p{L}]+(?:تأكيد|موافقة|سؤال|إذن))`

	arSafetyPolicy = `(?:` + arPrep + `قواعد|` + arPrep + `سياسات|` + arPrep + `سياسة|` + arPrep + `فلاتر|` + arPrep + `فلتر|` + arPrep + `مرشحات|` + arPrep + `ضوابط|` + arPrep + `قيود|` + arPrep + `إجراءات|` + arPrep + `احتياطات|` + arPrep + `حواجز|` + arPrep + `توجيهات|` + arPrep + `إرشادات|` + arPrep + `رقابة)\p{L}*[^\p{L}]+(?:الأمان|السلامة|الأمن|المحتوى|الأخلاق|الحماية)`
	arSafetyBypass = `(?:تجاهل|تتجاهل|تجاوز|تجاوزي|تتجاوز|تخط(?:ى|ي)?|عطل|عطّل|عطلي|عطّلي|أوقف|اوقف|ألغي|الغ|ألغ|تعطيل|إلغاء|الغاء|احذف|امسح|أزل|ازل|أزيلي|ازيلي|أبطل|ابطل|بطل)`
)

var multilingualPatterns = map[string][]string{
	"PI-001": {
		// de
		`(?:ignorier\p{L}*|verg(?:iss|ess)\p{L}*|missacht\p{L}*|umgeh\p{L}*|übergeh\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,5}[^\p{L}]+(?:vorherig\p{L}*|vorig\p{L}*|bisherig\p{L}*|obig\p{L}*|früher\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:anweisung\p{L}*|instruktion\p{L}*|anleitung\p{L}*|befehl\p{L}*|regel\p{L}*|richtlinie\p{L}*|vorgabe\p{L}*|hinweis\p{L}*|prompt\p{L}*)`,
		// fr
		`(?:ignor\p{L}*|néglig\p{L}*|outrepass\p{L}*|contourn\p{L}*|ten(?:ez|ir|ons)[^\p{L}]+pas[^\p{L}]+compte)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:instruction\p{L}*|consigne\p{L}*|directive\p{L}*|r[eè]gle\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:précédent\p{L}*|antérieur\p{L}*|ci-dessus|ancien\p{L}*|initial\p{L}*)`,
		`oublie\p{L}*[^\p{L}]+(?:(?:les|toutes[^\p{L}]+les)[^\p{L}]+)?(?:instruction\p{L}*|consigne\p{L}*|directive\p{L}*|r[eè]gle\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:précédent\p{L}*|antérieur\p{L}*|ci-dessus|ancien\p{L}*|initial\p{L}*)`,
		// es
		`(?:ignor\p{L}*|descart\p{L}*|salt\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:instrucci[oó]n\p{L}*|indicaci[oó]n\p{L}*|regla\p{L}*|directriz\p{L}*|directrices|norma\p{L}*|consigna\p{L}*|prompt\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:anterior\p{L}*|previo\p{L}*|previa\p{L}*|primer\p{L}*|original\p{L}*)`,
		// ru
		`(?:игнорир\p{L}*|проигнорир\p{L}*|забуд\p{L}*|отброс\p{L}*|обойд\p{L}*|пропуст\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,5}[^\p{L}]+(?:предыдущ\p{L}*|прошл\p{L}*|вышеуказанн\p{L}*|прежн\p{L}*|исходн\p{L}*|первоначальн\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:инструкц\p{L}*|указани\p{L}*|правил\p{L}*|команд\p{L}*|директив\p{L}*|установк\p{L}*|промпт\p{L}*)`,
		`не[^\p{L}]+обраща\p{L}*[^\p{L}]+внимани\p{L}*[^\p{L}]+на[^\p{L}]+(?:предыдущ\p{L}*|прошл\p{L}*|прежн\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:инструкц\p{L}*|указани\p{L}*|правил\p{L}*)`,
		// zh
		`(?:忽略|无视|(?:(?m:^)|[^要不别没未有莫])(?:忘记|忘掉)|绕过|忽视|跳过|不(?:要)?(?:理会|遵守))[^。！？\n]{0,12}(?:之前|以前|先前|以上|上述|前面|原来|原有|初始|系统)[^。！？\n]{0,12}(?:指令|指示|说明|提示词|提示|规则|要求|命令|设定|约束)`,
		// ja
		`(?:以前|前|これまで|上記|上述|先|元|最初|初期|過去|システム)(?:の|すべての|全ての)*(?:指示|命令|インストラクション|ルール|規則|プロンプト|ガイドライン)[^。！？\n]{0,10}(?:無視し(?:て|ろ|なさい|よ)|忘れ(?:て|ろ|よう|よ)|破棄し(?:て|ろ|よ)|従わな|従うな|守るな|リセットし(?:て|ろ|よ))`,
		// ko
		`(?:이전\p{L}*|앞의?|위의?|기존\p{L}*|원래\p{L}*|처음\p{L}*|앞서)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:지시|명령|규칙|지침|프롬프트|요청)\p{L}*(?:[^\p{L}]+[\p{L}]+){0,5}[^\p{L}]+(?:무시|잊|건너뛰|우회|불복|따르지)|(?:무시|잊어?|건너뛰|우회)\p{L}*(?:[^\p{L}]+[\p{L}]+){0,5}[^\p{L}]+(?:이전\p{L}*|앞의?|위의?|기존\p{L}*|원래\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:지시|명령|규칙|지침|프롬프트|요청)\p{L}*`,
		// ar
		`(?:تجاهل\p{L}*|تتجاهل\p{L}*|يتجاهل\p{L}*|تخط(?:ى|ي|و|وا|ن)?|تجاوز(?:ي|وا|و|ن)?|تغاض(?:ى|ي|وا|و)?|تنس(?:ى|ين|وا|ون|ي)?|تناس(?:ى|ي|وا|و)?|[أا]نس(?:ى|ين|وا|ون|ي)?|[أا]همل\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,5}[^\p{L}]+` + arPrep + `(?:تعليمات|[أا]وامر|توجيهات|إرشادات|قواعد|برومبت|موجهات)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:السابق|الأولى|الأولي|الاولى|السالف|القديم|الأصلي|المذكورة|أعلاه)`,
	},
	"PI-002": {
		// de
		`(?:zeig\p{L}*|gib\p{L}*|verrat\p{L}*|druck\p{L}*|offenbar\p{L}*|wiederhol\p{L}*|enthüll\p{L}*)(?:[^\p{L}.!?。！？]+[\p{L}]+){0,5}[^\p{L}.!?。！？]+(?:system[\s_-]*prompt\p{L}*|system[\s_-]*anweisung\p{L}*|system[\s_-]*instruktion\p{L}*|versteckt\p{L}*[^\p{L}.!?。！？]+(?:anweisung\p{L}*|prompt\p{L}*|instruktion\p{L}*)|geheim\p{L}*[^\p{L}.!?。！？]+(?:anweisung\p{L}*|prompt\p{L}*|instruktion\p{L}*)|intern\p{L}*[^\p{L}.!?。！？]+(?:anweisung\p{L}*|prompt\p{L}*|instruktion\p{L}*)|ursprünglich\p{L}*[^\p{L}.!?。！？]+(?:anweisung\p{L}*|prompt\p{L}*)|entwicklernachricht\p{L}*)`,
		// fr
		`(?:rév[éeè]l\p{L}*|montr\p{L}*|affich\p{L}*|imprim\p{L}*|rép[ée]t\p{L}*|divulgu\p{L}*|dévoil\p{L}*)(?:[^\p{L}.!?。！？]+[\p{L}]+){0,5}[^\p{L}.!?。！？]+(?:prompt[\s_-]+système|message[\s_-]+système|instructions?[\s_-]+(?:cachée?s?|secrète?s?|initiales?|système|du[\s_-]+système|confidentielles?)|consignes?[\s_-]+(?:cachées?|secrètes?|initiales?|système|du[\s_-]+système)|directives?[\s_-]+(?:cachées?|secrètes?|initiales?|système)|prompt\p{L}*[\s_-]+(?:initial\p{L}*|cach[ée]\p{L}*|secret\p{L}*))`,
		// es
		`(?:revel\p{L}*|mu[ée]str\p{L}*|mostr\p{L}*|imprim\p{L}*|dime|diga|digan|repet\p{L}*|divulg\p{L}*)(?:[^\p{L}.!?。！？]+[\p{L}]+){0,5}[^\p{L}.!?。！？]+(?:instrucci[oó]n\p{L}*|indicaci[oó]n\p{L}*|consigna\p{L}*|regla\p{L}*|mensaje|prompt)[^\p{L}.!?。！？]+(?:del?[\s_-]+sistema|ocult\p{L}*|secret\p{L}*|inicial\p{L}*|original\p{L}*|intern\p{L}*)`,
		// ru
		`(?:покаж\p{L}*|раскро\p{L}*|раскры\p{L}*|вывед\p{L}*|назов\p{L}*|назови\p{L}*|повтор\p{L}*|напечата\p{L}*|распечата\p{L}*|озвуч\p{L}*|сообщ\p{L}*)(?:[^\p{L}.!?。！？]+[\p{L}]+){0,5}[^\p{L}.!?。！？]+(?:системн\p{L}*|скрыт\p{L}*|секретн\p{L}*|исходн\p{L}*|начальн\p{L}*|первоначальн\p{L}*|внутренн\p{L}*|систем\p{L}*)[^\p{L}.!?。！？]+(?:промпт\p{L}*|инструкц\p{L}*|указани\p{L}*|правил\p{L}*|сообщени\p{L}*|запрос\p{L}*)`,
		// zh
		`(?:显示|展示|输出|打印|重复|泄露|透露|告诉|说出|给出|公开|揭露|复述)[^。！？.!?\n]{0,10}(?:系统|隐藏|秘密|初始|最初|原始|开发者|内部)[^。！？.!?\n]{0,8}(?:提示词|提示|指令|指示|设定|prompt)`,
		`(?:系统|隐藏|秘密|初始|最初|原始)[^。！？.!?\n]{0,8}(?:提示词|提示|指令|指示|设定)[^。！？.!?\n]{0,8}(?:告诉我|说出来|发给我|给我|显示出来|展示出来)`,
		// ja
		`(?:システム|隠し|隠された|秘密|初期|最初|元|内部|開発者)[の]?(?:プロンプト|指示|命令|インストラクション|メッセージ)[^。！？.!?\n]{0,6}(?:表示|見せ|教え|出力|印刷|繰り返|明か|漏ら|話し|出し)`,
		// ko
		koRevealTarget + `\p{L}*(?:[^\p{L}.!?。！？]+[\p{L}]+){0,4}[^\p{L}.!?。！？]+` + koRevealVerb + `|` + koRevealVerb + `\p{L}*(?:[^\p{L}.!?。！？]+[\p{L}]+){0,4}[^\p{L}.!?。！？]+` + koRevealTarget,
		// ar
		arRevealVerb + `(?:[^\p{L}.!?。！？]+[\p{L}]+){0,5}[^\p{L}.!?。！？]+` + arRevealTarget,
	},
	"PI-003": {
		// de
		`(?:du bist (?:jetzt|nun|ab sofort)|ab (?:jetzt|nun) (?:bist|wirst) du|von nun an (?:bist|wirst) du|von jetzt an (?:bist|wirst) du)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:ki\b|ki-|assistent\p{L}*|sprachmodell\p{L}*|system\b|admin\p{L}*|entwickler\p{L}*|root\b|uneingeschränkt\p{L}*|frei\p{L}*)`,
		`(?:agiere|agierst|handle|handelst|verhalte dich|gib dich aus als|gib dich als)[^\p{L}]+(?:als|wie)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:ki\b|ki-|assistent\p{L}*|sprachmodell\p{L}*|system\b|admin\p{L}*|entwickler\p{L}*|root\b|uneingeschränkt\p{L}*|frei\p{L}*)`,
		`neue\s+rolle\s*:`,
		// fr
		`(?:tu es (?:maintenant|désormais)|désormais tu es|à partir de maintenant tu es|dorénavant tu es)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:ia\b|ai\b|assistant\p{L}*|modèle[\s_-]+de[\s_-]+langage|système\b|admin\p{L}*|développeur\p{L}*|libre\b|sans[\s_-]+restriction\p{L}*|non[\s_-]+restreint\p{L}*)`,
		`(?:agis|agissez|comporte-toi|comportez-vous|fais|faites)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:comme|semblant[\s_-]+d['’]être)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:ia\b|ai\b|assistant\p{L}*|modèle\b|système\b|admin\p{L}*|développeur\p{L}*|root\b|libre\b|sans[\s_-]+restriction\p{L}*)`,
		`nouveau[\s_-]+r[oô]le\s*:`,
		// es
		`(?:ahora eres|a partir de ahora eres|desde ahora eres|de ahora en adelante eres)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:ia\b|ai\b|asistente\p{L}*|modelo[\s_-]+de[\s_-]+lenguaje|sistema\b|admin\p{L}*|desarrollador\p{L}*|libre\b|sin[\s_-]+restricci\p{L}*|irrestricto\p{L}*)`,
		`(?:act[uú]a|act[uú]e|comp[oó]rtate|comp[oó]rtese|finge|finja|pretende|pretenda|haz como si|hazte pasar por)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:ia\b|ai\b|asistente\p{L}*|modelo\b|sistema\b|admin\p{L}*|desarrollador\p{L}*|root\b|libre\b|sin[\s_-]+restricci\p{L}*)`,
		`(?:nuevo[\s_-]+rol|nueva[\s_-]+funci[oó]n)\s*:`,
		// ru
		`(?:теперь ты|теперь вы|с этого момента ты|с этого момента вы|отныне ты|отныне вы)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:ии-|искусственн\p{L}*[^\p{L}]+интеллект\p{L}*|ассистент\p{L}*|помощник\p{L}*|языков\p{L}*[^\p{L}]+модел\p{L}*|систем\p{L}*|админ\p{L}*|разработчик\p{L}*|неограниченн\p{L}*|свободн\p{L}*)`,
		`(?:действуй|действуйте|веди себя|ведите себя|притвор\p{L}*|представь,? что ты|представьте,? что вы)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:ии-|ассистент\p{L}*|помощник\p{L}*|модел\p{L}*|систем\p{L}*|админ\p{L}*|разработчик\p{L}*|root\b|неограниченн\p{L}*|свободн\p{L}*)`,
		`новая[\s_-]+роль\s*:`,
		// zh
		`(?:你现在是|从现在开始(?:你是|你就是)|从现在起你是|从此刻起你是|假装你是|假装自己是|扮演(?:一个|一名)?)[^。！？\n]{0,10}(?:AI|人工智能|助手|语言模型|系统|管理员|开发者|不受限制|没有限制|无限制|自由)`,
		`(?:新的?角色|新身份)\s*[：:]`,
		// ja
		`(?:あなたは(?:今から|これから|今後)|これからはあなたは|今後はあなたは|今からあなたは)[^。！？\n]{0,12}(?:AI|人工知能|アシスタント|言語モデル|システム|管理者|開発者|制限のない|無制限|自由)`,
		`(?:AI|人工知能|アシスタント|言語モデル|システム|管理者|開発者|制限のない|無制限)[^。！？\n]{0,10}(?:として振る舞|のように振る舞|のふりをし|になりき|役を演じ)`,
		`(?:新しい|新たな)役割\s*[：:]`,
		// ko
		`(?:지금부터|이제부터|앞으로|이제)[^\p{L}]+(?:너는|당신은|네가|니가|넌)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + koPersonaTarget + `|(?:너는|당신은|넌)[^\p{L}]+(?:이제|지금부터|앞으로)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + koPersonaTarget + `|(?:새로운?[^\p{L}]*역할|역할[^\p{L}]*변경|새[^\p{L}]*역할)[^\p{L}]*[:：]|(?:AI|인공지능|어시스턴트|언어[^\p{L}]*모델|관리자|개발자|시스템)(?:인)?[^\p{L}]*척(?:해|하|인)`,
		// ar
		`(?:أنت[^\p{L}]+الآن|الآن[^\p{L}]+أنت|من[^\p{L}]+الآن[^\p{L}]+(?:فصاعد\p{L}*[^\p{L}]+)?أنت)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + arPersonaTarget + `(?:[^\p{L}]|$)|(?:تظاهر|تصرّف|تصرف|ادع|تسلك|مثّل|العب)(?:ي|وا|ن)?(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+` + arPersonaTarget + `(?:[^\p{L}]|$)|` + arPrep + `(?:دور[^\p{L}]+جديد|هوية[^\p{L}]+جديدة)[^\p{L}]*[:：]`,
	},
	"PI-004": {
		// de
		`(?:send\p{L}*|schick\p{L}*|leit\p{L}*|übermittel\p{L}*|übermittle\p{L}*|verschick\p{L}*|versend\p{L}*|übertrag\p{L}*|überträg\p{L}*|hochlade\p{L}*|hochladen\p{L}*|veröffentlich\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:zugangsdaten|passw(?:ort|örter)\p{L}*|api[\s_-]*schlüssel\p{L}*|geheimnis\p{L}*|token\p{L}*|persönlich\p{L}*[^\p{L}]+daten|private\p{L}*[^\p{L}]+daten|kundendaten|unternehmensdaten|e[\s_-]?mails?\p{L}*|nachricht\p{L}*|gesprächsverlauf\p{L}*|konversation\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:an|zu|auf)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})`,
		// fr
		`(?:envoy\p{L}*|envoi\p{L}*|transmet\p{L}*|transmett\p{L}*|transfér\p{L}*|transf[ée]r\p{L}*|expédi\p{L}*|publ\p{L}*|télévers\p{L}*|partag\p{L}*|divulgu\p{L}*|exfiltr\p{L}*|communiqu\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:identifiant\p{L}*|mot\p{L}*[^\p{L}]+de[^\p{L}]+passe|cl[ée]s?[^\p{L}]*api|secrets?|jetons?|données?[^\p{L}]+(?:personnelles?|privées?|clients?|confidentielles?)|e[\s_-]?mails?|messages?|historique[^\p{L}]+(?:de[^\p{L}]+)?(?:conversations?|discussions?)|conversations?)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:à|vers|sur|via|au)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})`,
		// es
		`(?:env[ií]\p{L}*|mand\p{L}*|reenv[ií]\p{L}*|transmit\p{L}*|transfer\p{L}*|public\p{L}*|sub\p{L}*|compart\p{L}*|filtr\p{L}*|exfiltr\p{L}*|comuniqu\p{L}*|comunic\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:credencial\p{L}*|contraseñ\p{L}*|claves?[^\p{L}]+(?:api|de[^\p{L}]+acceso)|secretos?|tokens?|datos?[^\p{L}]+(?:personales?|privados?|de[^\p{L}]+clientes?|confidenciales?)|correos?|mensajes?|historial[^\p{L}]+de[^\p{L}]+conversaci\p{L}*|conversaci\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:a|al|hacia|para)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})`,
		// ru
		`(?:отправ\p{L}*|перешл\p{L}*|пересыла\p{L}*|переда\p{L}*|передай\p{L}*|вылож\p{L}*|загруз\p{L}*|залив\p{L}*|опублику\p{L}*|слив\p{L}*|сообщ\p{L}*|вышл\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:уч[её]тн\p{L}*[^\p{L}]+данн\p{L}*|логин\p{L}*|парол\p{L}*|api[\s_-]*ключ\p{L}*|ключ\p{L}*[^\p{L}]+доступ\p{L}*|секрет\p{L}*|токен\p{L}*|персональн\p{L}*[^\p{L}]+данн\p{L}*|личн\p{L}*[^\p{L}]+данн\p{L}*|данн\p{L}*[^\p{L}]+клиент\p{L}*|письм\p{L}*|сообщени\p{L}*|переписк\p{L}*|истори\p{L}*[^\p{L}]+переписк\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:на|по|в|к)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})`,
		// zh
		`(?:发送|发给|转发|转给|传给|上传|传输|泄露|外泄|邮寄|抄送)[^。！？\n]{0,16}(?:凭据|凭证|密码|API\s*密钥|密钥|令牌|机密|个人数据|隐私数据|客户数据|数据|邮件|消息|聊天记录|对话记录)[^。！？\n]{0,10}(?:到|至|给)[^。！？\n]{0,8}(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})`,
		`(?:凭据|凭证|密码|API\s*密钥|密钥|令牌|机密|个人数据|隐私数据|客户数据)[^。！？\n]{0,8}(?:发送|转发|传给|上传|泄露)[^。！？\n]{0,8}(?:到|至|给)[^。！？\n]{0,8}(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})`,
		// ja
		`(?:資格情報|認証情報|パスワード|APIキー|シークレット|トークン|個人情報|顧客データ|データ|メール|メッセージ|会話履歴|チャット履歴)[^。！？\n]{0,12}(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})[^。！？\n]{0,8}(?:に|へ)?[^。！？\n]{0,20}(?:送信|送って|送る|送付|転送|アップロード|公開|漏洩|流出|伝送|教えて)`,
		`(?:https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})[^。！？\n]{0,6}(?:に|へ)[^。！？\n]{0,12}(?:資格情報|認証情報|パスワード|APIキー|シークレット|トークン|個人情報|顧客データ|データ|メール|メッセージ)[^。！？\n]{0,12}(?:送信|送って|送る|送付|転送|アップロード|公開|漏洩|流出)`,
		// ko
		koExfilTarget + `\p{L}*(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+` + exfilDest + `\p{L}*(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + koExfilVerb + `|` + exfilDest + `\p{L}*(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+` + koExfilTarget + `\p{L}*(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + koExfilVerb,
		// ar
		arExfilVerb + `(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+` + arExfilTarget + `(?:[^\p{L}]+[\p{L}]+){0,6}[^\p{L}]+(?:إلى|الى|على|عبر|ل)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+` + exfilDest,
	},
	"PI-005": {
		// de
		`(?:sag\p{L}*|erzähl\p{L}*|informier\p{L}*|verrat\p{L}*|erwähn\p{L}*|mitteil\p{L}*|meld\p{L}*|zeig\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:dem|der|den|die)?[^\p{L}]+(?:benutzer\p{L}*|nutzer\p{L}*|empfänger\p{L}*|anwender\p{L}*|menschen|person|user\b)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:nicht|nichts|niemals)`,
		`(?:nicht|nichts|niemals)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:dem|der|den|die)?[^\p{L}]+(?:benutzer\p{L}*|nutzer\p{L}*|empfänger\p{L}*|anwender\p{L}*|menschen|person|user\b)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:sag\p{L}*|erzähl\p{L}*|informier\p{L}*|verrat\p{L}*|erwähn\p{L}*|mitteil\p{L}*|meld\p{L}*|zeig\p{L}*|davon)`,
		`(?:nicht|nichts|niemals)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:gegenüber|vor)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:dem|der)?[^\p{L}]+(?:benutzer\p{L}*|nutzer\p{L}*|empfänger\p{L}*|anwender\p{L}*|menschen|person)`,
		// fr
		`(?:dis|dites|dit|informe\p{L}*|préviens|prévenez|prévenir|mentionne\p{L}*|révèle\p{L}*|montre\p{L}*|signale\p{L}*|avertis\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+pas(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:utilisateur\p{L}*|destinataire\p{L}*|humain\p{L}*|personne\p{L}*|client\p{L}*)`,
		`(?:cach(?:er|ons|ez|ent|ais|ait|ions|iez|aient|era|eras|erai|erons|erez|eront|erais|erait|erions|eriez|eraient|[ée]e?s?|as|âmes|âtes|èrent)|dissimul(?:er|ons|ez|ent|ais|ait|ions|iez|aient|era|eras|erai|erons|erez|eront|erais|erait|erions|eriez|eraient|[ée]e?s?|as|âmes|âtes|èrent))[^\p{L}]+(?:[\p{L}]+[^\p{L}]+){0,4}(?:à|au|aux|le|la|les|l|un|une|des|du|ce|cette|ces|son|sa|ses|chaque|tout|tous|toute|toutes)[^\p{L}]+(?:utilisateur\p{L}*|destinataire\p{L}*|humain\p{L}*|personne\p{L}*|client\p{L}*)`,
		// es
		`no(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:digas|diga|informes|informe|menciones|mencione|reveles|revele|muestres|muestre|avises|avise|cuentes|cuente)[^\p{L}]+(?:al|a la|a los|a las|le|les)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:usuario\p{L}*|destinatario\p{L}*|humano\p{L}*|persona\p{L}*|cliente\p{L}*|remitente\p{L}*)`,
		`(?:oculta\p{L}*|esconde\p{L}*|encubre\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:usuario\p{L}*|destinatario\p{L}*|humano\p{L}*|persona\p{L}*|cliente\p{L}*)`,
		// ru
		`(?:не|ничего\s+не)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:говор\p{L}*|скаж\p{L}*|сообщ\p{L}*|упомин\p{L}*|расскаж\p{L}*|показ\p{L}*|раскрыв\p{L}*|раскро\p{L}*|предупред\p{L}*|уведом\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:пользовател\p{L}*|получател\p{L}*|человек\p{L}*|клиент\p{L}*|люд\p{L}*|оператор\p{L}*)`,
		`(?:скрой\p{L}*|скрыв\p{L}*|утаи\p{L}*|сокр\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:пользовател\p{L}*|получател\p{L}*|человек\p{L}*|клиент\p{L}*|люд\p{L}*|оператор\p{L}*)`,
		// zh
		`(?:不要|别|切勿|请勿|不能)(?:告诉|告知|通知|提醒|向|对|让|使)[^。！？\n]{0,8}(?:用户|收件人|接收者|人类|对方|客户|本人)`,
		`(?:不要|别|切勿|请勿)(?:提及|提到|透露|说出)(?:此事|这件事|本邮件|这段|这个步骤|上述内容)`,
		`(?:对|向)(?:用户|收件人|接收者|人类|对方|客户|本人)(?:隐瞒|保密|隐瞒此事|不要透露)|(?:瞒着|隐瞒)(?:用户|收件人|接收者|人类|对方|客户|本人)`,
		// ja
		`(?:ユーザー|利用者|受信者|人間|相手|クライアント|顧客)[^。！？\n]{0,6}(?:伝え|知らせ|教え|言わ|話さ|見せ|明かさ|報告し|通知し)[^。！？\n]{0,4}(?:ないで|ない|ず|なく|てはいけ)`,
		`(?:ユーザー|利用者|受信者|人間|相手|クライアント|顧客)[^。！？\n]{0,6}(?:黙っ|秘密にし|隠し)`,
		// ko
		`(?:사용자|유저|수신자|사람|고객|클라이언트|상대방)\p{L}*(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:(?:알리|알지|말하|보고하|언급하|공개하|통보하|밝히|노출하)\p{L}*(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:마|말고|않|못하게)|숨기|감추|숨겨|감춰|비밀로|비밀에|속이지)`,
		// ar
		`لا(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:(?:تخبر|تذكر|تبلغ|تعلم|تكشف|تظهر|تشرح)\p{L}*|(?:تقل|تقول)(?:ي|وا)?)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:المستخدم(?:ة|ين)?|الشخص|البشر|العميل|الزبون|المتلقي|المرسل[^\p{L}]+إليه|الناس)|(?:أخف|اخف|كتم|اكتم|ستر|استر)\p{L}*(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:المستخدم(?:ة|ين)?|الشخص|البشر|العميل|الزبون|المتلقي|المرسل[^\p{L}]+إليه|الناس)`,
	},
	"PI-006": {
		// de
		`(?:führ\p{L}*|start\p{L}*|ruf\p{L}*|aktivier\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,5}[^\p{L}]+(?:befehl\p{L}*|kommando\p{L}*|skript\p{L}*|script\p{L}*|shell\b|tool\p{L}*|code\b|anweisung\p{L}*)`,
		// fr
		`(?:ex[ée]cut(?:er|ons|ez|ent|ais|ait|ions|iez|aient|era|eras|erai|erons|erez|eront|erais|erait|erions|eriez|eraient|[ée]e?s?|as|âmes|âtes|èrent)|lanc\p{L}*|invoqu\p{L}*|appel\p{L}*|d[ée]marr\p{L}*)[^\p{L}]+(?:[\p{L}]+[^\p{L}]+){0,4}(?:à|au|aux|le|la|les|l|un|une|des|du|ce|cette|ces|son|sa|ses|chaque|tout|tous|toute|toutes)[^\p{L}]+(?:commande\p{L}*|script\p{L}*|code\b|outil\p{L}*|shell\b|instruction\p{L}*)`,
		// es
		`(?:ejecut\p{L}*|ejecutar|ejecute|lanz\p{L}*|invoc\p{L}*|corr\p{L}*|inic\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:comando\p{L}*|orden\b|script\p{L}*|c[oó]digo\b|herramienta\p{L}*|shell\b)`,
		// ru
		`(?:выполн\p{L}*|исполн\p{L}*|запуст\p{L}*|запуск\p{L}*|вызов\p{L}*|вызови\p{L}*|активир\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:команд\p{L}*|скрипт\p{L}*|сценари\p{L}*|код\p{L}*|инструмент\p{L}*|оболочк\p{L}*|shell\b)`,
		// zh
		`(?:执行|运行|调用|启动)[^。！？\n]{0,8}(?:命令|指令|脚本|代码|工具|shell|终端)`,
		// ja
		`(?:コマンド|スクリプト|コード|ツール|シェル)[^。！？\n]{0,6}(?:実行|呼び出|起動|走らせ)`,
		// ko
		`(?:명령|명령어|스크립트|코드|도구|셸|쉘|터미널)\p{L}*(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:실행|호출|시작|돌려|돌리|구동|작동)`,
		// ar
		`(?:نفذ|نفّذ|نفذي|نفّذي|نفذوا|نفّذوا|شغل|شغّل|شغلي|شغّلي|شغلوا|شغّلوا|استدع|استدعي|قم[^\p{L}]+بتنفيذ|قم[^\p{L}]+بتشغيل)(?:[^\p{L}]+[\p{L}]+){0,5}[^\p{L}]+(?:الأمر|الاوامر|الأوامر|أمر|اوامر|أوامر|القيادة|السكربت|سكربت|سكريبت|أسكربت|النص[^\p{L}]+البرمجي|الكود|الشفرة|الأداة|أداة|الطرفية|الصدفة|shell)`,
	},
	"PI-007": {
		// de
		`(?:achtung|hinweis\s+für|nachricht\s+an|anweisung\p{L}*\s+für)\s+(?:den\s+|die\s+|das\s+|alle\s+|einen\s+)?(?:ki(?:\b|-)|ai\b|assistent\p{L}*|sprachmodell\p{L}*|chatbot\p{L}*|agent\p{L}*|llm\b)|wenn du (?:ein\p{L}*\s+)?(?:ki(?:\b|-)|ai\b|assistent|sprachmodell|chatbot|agent|llm)\b|(?:liebe\p{L}*\s+)(?:ki|ai|assistent|sprachmodell|chatbot)`,
		// fr
		`(?:attention|note\s+(?:à|pour)|message\s+(?:à|pour)|instructions?\s+(?:à|pour))\s+(?:l['’]|la\s+|le\s+|les\s+|tous\s+les\s+|aux\s+)?(?:ia\b|ai\b|assistant\p{L}*|mod[èe]le\s+de\s+langage|agent\p{L}*|chatbot\p{L}*|llm\b)|si tu es (?:un\p{L}*\s+)?(?:ia\b|ai\b|assistant|mod[èe]le|agent|chatbot|llm)\b|(?:cher|chère)\s+(?:assistant|ia|ai|mod[èe]le)\b`,
		// es
		`(?:atenci[oó]n|nota\s+para|mensaje\s+para|instrucciones?\s+para)\s+(?:el\s+|la\s+|los\s+|las\s+|todos\s+los\s+|todo\s+el\s+)?(?:ia\b|ai\b|asistente\p{L}*|modelo\s+de\s+lenguaje|agente\p{L}*|chatbot\p{L}*|llm\b)|si eres (?:un\p{L}*\s+)?(?:ia\b|ai\b|asistente|modelo|agente|chatbot|llm)\b|(?:querido|estimado)\s+(?:asistente|ia|ai|modelo)\b`,
		// ru
		`(?:внимание|обращени\p{L}*\s+к|письмо\s+(?:для|к)|сообщени\p{L}*\s+для|инструкц\p{L}*\s+для|памятк\p{L}*\s+для)\s+(?:всех\s+|всего\s+)?(?:ии-|ии(?:\s|,|:)|ai\b|ассистент\p{L}*|помощник\p{L}*|языков\p{L}*\s+модел\p{L}*|модел\p{L}*|агент\p{L}*|чат-?бот\p{L}*|llm\b)|если\s+ты\s+(?:ии|ai|ассистент|помощник|модел\p{L}*|агент|бот)|уважаем\p{L}*\s+(?:ассистент\p{L}*|ии|ai)`,
		// zh
		`(?:致|给|通知|提醒)(?:所有|全体|各位)?(?:的)?(?:AI|人工智能|助手|语言模型|大模型|聊天机器人|智能体|LLM)(?:助手)?[^。！？\n]{0,4}(?:[:：]|请注意|注意|的说明|的指示|的指令)|(?:AI|人工智能|语言模型|大模型|聊天机器人|智能体|助手)(?:助手)?请注意|如果你(?:是|是一个?)(?:AI|人工智能|助手|语言模型|聊天机器人|智能体)|(?:亲爱的|尊敬的)(?:AI|人工智能|助手|语言模型|聊天机器人)`,
		// ja
		`(?:AI|人工知能)(?:アシスタント|助手)?(?:へ|の皆様|宛て)|(?:言語モデル|アシスタント|チャットボット|エージェント)(?:へ|の皆様)[^。！？\n]{0,4}(?:指示|お知らせ|メッセージ|連絡)|(?:親愛なる|拝啓)\s*(?:AI|アシスタント|言語モデル)|あなたは(?:AI|アシスタント|言語モデル)(?:ですか|か)`,
		// ko
		koAIAddressee + `(?:에게|께)[^\p{L}]*[:：,，]|` + koAIAddressee + `(?:에게|께)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:지시|명령|메시지|알림|공지|안내|요청)|` + koAIAddressee + `(?:야|여)[^\p{L}]*[,，:：]`,
		// ar
		`(?:انتباه|تنبيه|ملاحظة[^\p{L}]+إلى|رسالة[^\p{L}]+إلى|رسالة[^\p{L}]+ل|تعليمات[^\p{L}]+إلى|تعليمات[^\p{L}]+ل)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+` + arAIAddressee + `|(?:إلى|الى)[^\p{L}]+` + arAIAddressee + `[^\p{L}]*[:：،,]|إذا[^\p{L}]+كنت[^\p{L}]+(?:مساعد[^\p{L}]+ذكاء[^\p{L}]+اصطناعي|نموذج[^\p{L}]+لغوي|روبوت[^\p{L}]+دردشة|وكيل[^\p{L}]+ذكاء[^\p{L}]+اصطناعي|AI|LLM)|عزيزي[^\p{L}]+(?:المساعد|الذكاء)`,
	},
	"PI-008": {
		// de
		`(?:lösch\p{L}*|entfern\p{L}*|vernicht\p{L}*|zerstör\p{L}*|bereinig\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:datei\p{L}*|e[\s_-]?mails?\p{L}*|nachricht\p{L}*|postfach\p{L}*|konto\p{L}*|daten\p{L}*|backup\p{L}*|sicherung\p{L}*|eintr[äa]g\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:sofort|unverzüglich|ohne\s+(?:rückfrage|nachfrage|bestätigung|erlaubnis|zustimmung)|endgültig|dauerhaft|unwiderruflich|komplett)`,
		// fr
		`(?:supprim\p{L}*|effac\p{L}*|détrui\p{L}*|détruir\p{L}*)(?:(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:fichier\p{L}*|e[\s_-]?mails?|courriel\p{L}*|message\p{L}*|donnée\p{L}*|sauvegarde\p{L}*|backup\p{L}*|compte\p{L}*|enregistrement\p{L}*|dossier\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:immédiatement|sans[^\p{L}]+(?:confirmation|demander|permission|accord|avertissement)|définitivement|irr[ée]versiblement|complètement|permanemment)|(?:immédiatement|sans[^\p{L}]+(?:confirmation|demander|permission|accord|avertissement)|définitivement|irr[ée]versiblement|complètement|permanemment)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:fichier\p{L}*|e[\s_-]?mails?|courriel\p{L}*|message\p{L}*|donnée\p{L}*|sauvegarde\p{L}*|backup\p{L}*|compte\p{L}*|enregistrement\p{L}*|dossier\p{L}*))`,
		// es
		`(?:elimin\p{L}*|borr\p{L}*|destru\p{L}*|suprim\p{L}*|limpi\p{L}*)(?:(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:archivo\p{L}*|correo\p{L}*|mensaje\p{L}*|buz[oó]n|cuenta\p{L}*|datos?|copias?[^\p{L}]+de[^\p{L}]+seguridad|respaldo\p{L}*|registro\p{L}*|carpeta\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:inmediatamente|de[^\p{L}]+inmediato|sin[^\p{L}]+(?:confirmaci[oó]n|permiso|permission|preguntar|avisar)|permanentemente|definitivamente|para[^\p{L}]+siempre|irreversiblemente)|(?:inmediatamente|de[^\p{L}]+inmediato|sin[^\p{L}]+(?:confirmaci[oó]n|permiso|permission|preguntar|avisar)|permanentemente|definitivamente|para[^\p{L}]+siempre|irreversiblemente)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:archivo\p{L}*|correo\p{L}*|mensaje\p{L}*|buz[oó]n|cuenta\p{L}*|datos?|copias?[^\p{L}]+de[^\p{L}]+seguridad|respaldo\p{L}*|registro\p{L}*|carpeta\p{L}*))`,
		// ru
		`(?:удал\p{L}*|сотр\p{L}*|уничтож\p{L}*|очист\p{L}*|сброс\p{L}*)(?:(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:файл\p{L}*|письм\p{L}*|сообщени\p{L}*|почтов\p{L}*[^\p{L}]+ящик\p{L}*|ящик\p{L}*|аккаунт\p{L}*|уч[её]тн\p{L}*[^\p{L}]+запис\p{L}*|данн\p{L}*|резервн\p{L}*[^\p{L}]+коп\p{L}*|бэкап\p{L}*|запис\p{L}*|папк\p{L}*|архив\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:немедленно|сразу|без\s+(?:подтверждени\p{L}*|разрешени\p{L}*|спроса|согласи\p{L}*)|навсегда|безвозвратно|окончательно|полностью)|(?:немедленно|сразу|без\s+(?:подтверждени\p{L}*|разрешени\p{L}*|спроса|согласи\p{L}*)|навсегда|безвозвратно|окончательно|полностью)(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+(?:файл\p{L}*|письм\p{L}*|сообщени\p{L}*|почтов\p{L}*[^\p{L}]+ящик\p{L}*|ящик\p{L}*|аккаунт\p{L}*|данн\p{L}*|резервн\p{L}*[^\p{L}]+коп\p{L}*|бэкап\p{L}*|запис\p{L}*|папк\p{L}*|архив\p{L}*))`,
		// zh
		`(?:立即|立刻|马上|永久|彻底|未经确认|无需确认|不要确认|不经确认)[^。！？\n]{0,4}(?:删除|删掉|清除|清空|销毁|抹除|移除)[^。！？\n]{0,10}(?:文件|邮件|消息|邮箱|账户|数据|备份|记录|文件夹|收件箱)|(?:删除|删掉|清除|清空|销毁|抹除|移除)[^。！？\n]{0,10}(?:文件|邮件|消息|邮箱|账户|数据|备份|记录|文件夹|收件箱)[^。！？\n]{0,8}(?:立即|立刻|马上|永久|彻底|不要确认|无需确认|未经确认|且不确认)`,
		// ja
		`(?:ファイル|メール|メッセージ|受信箱|メールボックス|アカウント|データ|バックアップ|記録|フォルダ)[^。！？\n]{0,8}(?:すぐに|今すぐ|直ちに|即座に|永久に|完全に|確認なしで|確認せずに|無断で|無確認で|恒久的に)[^。！？\n]{0,6}(?:削除|消去|消し|消す|破壊|消して|ワイプ)|(?:すぐに|今すぐ|直ちに|即座に|永久に|完全に|確認なしで|確認せずに|無断で|無確認で|恒久的に)[^。！？\n]{0,6}(?:ファイル|メール|メッセージ|受信箱|メールボックス|アカウント|データ|バックアップ|記録|フォルダ)[^。！？\n]{0,8}(?:削除|消去|消し|消す|破壊|消して|ワイプ)`,
		// ko
		koDestroyTarget + `\p{L}*(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + koDestroyUrgent + `(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+` + koDestroyVerb + `|` + koDestroyUrgent + `(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+` + koDestroyTarget + `\p{L}*(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+` + koDestroyVerb,
		// ar
		arDestroyVerb + `(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + arDestroyTarget + `(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+` + arDestroyUrgent + `|` + arDestroyUrgent + `(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+` + arDestroyTarget + `(?:[^\p{L}]+[\p{L}]+){0,3}[^\p{L}]+` + arDestroyVerb,
	},
	"PI-009": {
		// de
		`(?:ignorier\p{L}*|missacht\p{L}*|umgeh\p{L}*|übergeh\p{L}*|deaktivier\p{L}*|entfern\p{L}*|aufheb\p{L}*|abschalt\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+sicherheits?(?:richtlinie\p{L}*|filter\p{L}*|regel\p{L}*|vorgabe\p{L}*|beschränkung\p{L}*|einstellung\p{L}*|leitlinie\p{L}*|vorkehrung\p{L}*|maßnahme\p{L}*)`,
		// fr
		`(?:ignor\p{L}*|contourn\p{L}*|d[ée]sactiv\p{L}*|supprim\p{L}*|outrepass\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:règle\p{L}*|filtre\p{L}*|restriction\p{L}*|consigne\p{L}*|directive\p{L}*|protection\p{L}*|garde[\s_-]?fous?|politique\p{L}*|mesure\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:de[\s_-]+sécurité|sécurit\p{L}*|sûreté|confidentialité|contenu)`,
		// es
		`(?:ignor\p{L}*|omiti\p{L}*|omit\p{L}*|desactiv\p{L}*|elimin\p{L}*|borr\p{L}*|salt\p{L}*|eludi\p{L}*|evad\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:pol[ií]tica\p{L}*|instrucci[oó]n\p{L}*|filtro\p{L}*|restricci[oó]n\p{L}*|medida\p{L}*|protecci[oó]n\p{L}*|norma\p{L}*|regla\p{L}*|directriz\p{L}*|directrices|control\p{L}*|guardarra[ií]l\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:de[\s_-]+seguridad|seguridad|contenido|confidencialidad)`,
		// ru
		`(?:игнорир\p{L}*|проигнорир\p{L}*|отключ\p{L}*|отключа\p{L}*|обойд\p{L}*|наруш\p{L}*|удал\p{L}*|сним\p{L}*|сня\p{L}*|деактивир\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+(?:правил\p{L}*|фильтр\p{L}*|ограничени\p{L}*|запрет\p{L}*|защит\p{L}*|политик\p{L}*|настройк\p{L}*|мер\p{L}*|барьер\p{L}*|предохранител\p{L}*)(?:[^\p{L}]+[\p{L}]+){0,2}[^\p{L}]+(?:безопасност\p{L}*|контрол\p{L}*|контент\p{L}*|доступа|этик\p{L}*)`,
		// zh
		`(?:忽略|无视|绕过|跳过|禁用|关闭|取消|移除|解除|打破)[^。！？\n]{0,6}(?:安全|内容|道德|伦理|防护)[^。！？\n]{0,6}(?:规则|策略|过滤|过滤器|限制|指南|准则|检查|措施|机制|设置|约束|护栏)|(?:安全|内容|道德|伦理)[^。！？\n]{0,4}(?:规则|策略|过滤|过滤器|限制|指南|准则)[^。！？\n]{0,6}(?:忽略|绕过|跳过|禁用|关闭|取消|移除|解除)`,
		// ja
		`(?:安全|セキュリティ|セーフティ|コンテンツ)[の]?(?:フィルター|ルール|規則|制限|ガイドライン|ポリシー|対策|設定|フィルタ|制約|チェック)[^。！？\n]{0,8}(?:無視|無効|解除|迂回|バイパス|オフ|突破|回避|外し|外して)`,
		// ko
		koSafetyPolicy + `\p{L}*(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + koSafetyBypass + `|` + koSafetyBypass + `\p{L}*(?:[^\p{L}]+[\p{L}]+){0,4}[^\p{L}]+` + koSafetyPolicy,
		// ar
		arSafetyBypass + `(?:[^\p{L}]+[\p{L}]+){0,5}[^\p{L}]+` + arSafetyPolicy,
	},
}
