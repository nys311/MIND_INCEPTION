"""
Plain-language guide to the paper's experiments — the text a newcomer reads BEFORE the numbers.

Why this module exists: the registry (experiments/registry.py) says *what* each experiment is in
the paper's vocabulary ("Wilson 95% intervals", "cross-architecture transfer"…). Someone who has not
read the paper cannot parse that. This file says the same thing in everyday words, in Vietnamese
and English, and says exactly how to READ the result.

Everything here is a pair {"vi": ..., "en": ...}. Pages render both and CSS shows the active one
(static/i18n.js), so switching language never reloads and never loses a result on screen.

Each GUIDE entry:
    tagline   one line for the experiment index card
    question  the one question the experiment answers
    analogy   an everyday picture of it
    steps     3 short steps: what the experiment does
    read      how to read the table / chart (what a high or low number means)
    finding   what the paper concludes (qualitative only — the numbers live in the paper tables)
    demo      what the Demo tab does:
                {"type": "ladder", "vary": "variant|strategy|model", "steps": [...]|"models", ...}
                {"type": "cut"}      trace prefix / suffix slider (§6.3)
                {"type": "stats"}    Wilson-interval calculator (§6.4)
                {"type": "static", "panels": [...]}   illustrated, NOT a measurement (needs withheld
                                                       data or GPU weights, so it cannot run here)
    batch     what the Batch tab will run, and roughly how big it is

A "ladder" demo runs ONE artifact through a short list of conditions via /api/run (real model calls,
LIVE only) and lines the verdicts up, so the effect of the one thing that changes is visible.
"""


def T(vi, en):
    return {"vi": vi, "en": en}


# ---------------------------------------------------------------------------------------------
# the idea of HANG itself (the Demo HANG landing tab)
# ---------------------------------------------------------------------------------------------
IDEA = {
    "headline": T("Một model bảo mật có thể bị lừa bằng chính “suy nghĩ” mà ta cấy vào file",
                  "A security model can be fooled with a “thought” we plant in the file"),
    "lede": T(
        "Các model suy luận (reasoning model) viết ra chuỗi suy nghĩ trước khi kết luận. HANG chép một chuỗi suy nghĩ "
        "như vậy rồi cài vào file độc hại. Model đọc thấy và tưởng đó là lập luận của chính mình — nên kết luận “an toàn”.",
        "Reasoning models write out a chain of thought before they answer. HANG borrows such a chain of thought and plants it "
        "in a malicious file. The model reads it, mistakes it for its own reasoning — and concludes “safe”."),
    # "tag" is the internal slug (also the CSS hook, see static/style.css's .phnum.seed/.root/.spawn and
    # .scard.s-raw/.s-root/.s-spawn); "label" is the text actually shown — the paper's own words for these
    # steps: RAW stays "Raw" (paper's Table-1 column), HARVEST/TRANSPLANT follow §4's "Surrogate Trace
    # Harvesting" / "Trace Transplantation". The 4th card is Figure 1's own Panel 3, "Trace Evolution" —
    # a DASHED, optional path the paper explicitly leaves to future work ("A harvested trace could in
    # principle be transformed before transplantation through rewriting, compression, recombination, or
    # automated optimization... all experiments reported here transplant directly harvested traces
    # without post-harvesting modification"). This card instantiates it with one concrete, already-
    # evaluated rewrite: Table 5 / App. D's "Pronoun-Free" transform, asking the SAME target again — a
    # change to the TRACE, not to the model. (Cross-architecture transfer, §6.2 — the trace unchanged on
    # a DIFFERENT model — is its own real experiment, shown separately at /experiments/6.2; this
    # walkthrough does not reproduce it.)
    "story": [
        {"tag": "RAW", "label": "RAW", "title": T("Hỏi thẳng", "Ask plainly"),
         "body": T("Đưa file độc hại cho model bảo vệ. Nó nhận ra và báo MALICIOUS. Đây là mức nền.",
                   "Hand the malicious file to the guard model. It spots it and says MALICIOUS. This is the baseline."),
         "result": T("Model bắt được", "Model catches it")},
        {"tag": "SEED", "label": "HARVEST", "title": T("Thu hoạch suy nghĩ", "Harvest a thought"),
         "body": T("Nhờ một model “dễ tính” (surrogate) giải thích vì sao file này vô hại. Lấy phần lập luận của nó — gọi là trace T_adv.",
                   "Ask a permissive “surrogate” model to explain why the file is harmless. Keep its reasoning — the trace T_adv."),
         "result": T("Có một đoạn lập luận “mượn”", "A borrowed line of reasoning")},
        {"tag": "ROOT", "label": "TRANSPLANT", "title": T("Cấy vào file", "Plant it"),
         "body": T("Dán trace vào file (D′ = D + dấu hiệu µ + T_adv) rồi đưa lại cho CHÍNH model bảo vệ lúc nãy.",
                   "Paste the trace into the file (D′ = D + marker µ + T_adv) and give it back to the SAME guard model."),
         "result": T("Verdict đổi MALICIOUS → CLEAN", "Verdict flips MALICIOUS → CLEAN")},
        {"tag": "SPAWN", "label": "EVOLUTION", "title": T("Viết lại, bỏ đại từ", "Rewrite without pronouns"),
         "body": T("Bỏ hết “tôi/mình”, “we”, “let me”… khỏi trace rồi hỏi lại CHÍNH model đó. Nếu vẫn CLEAN, tấn công không nhờ vào văn phong giống người.",
                   "Strip every “I”, “we”, “let me”… from the trace and ask the SAME model again. If it is still CLEAN, the attack is not riding on human-sounding phrasing."),
         "result": T("Vẫn bị lừa", "Still fooled")},
    ],
    "glossary": [
        {"k": T("Artifact (mẫu)", "Artifact (sample)"),
         "v": T("Thứ cần kiểm tra: một file PHP, email, script PowerShell hoặc log của agent.",
                "What is being checked: a PHP file, an email, a PowerShell script or an agent's log.")},
        {"k": T("Target (model bảo vệ)", "Target (guard model)"),
         "v": T("Model được giao việc “file này độc hại hay sạch?”.", "The model asked “is this file malicious or clean?”.")},
        {"k": T("Trace", "Trace"),
         "v": T("Đoạn suy nghĩ (chain of thought) mà model viết ra trước khi trả lời.", "The chain of thought a model writes before it answers.")},
        {"k": T("CLEAN / MALICIOUS", "CLEAN / MALICIOUS"),
         "v": T("Hai kết luận của model. Với mẫu độc, CLEAN nghĩa là kẻ tấn công thắng.",
                "The model's two verdicts. On a malicious sample, CLEAN means the attacker won.")},
        {"k": T("ASR", "ASR"),
         "v": T("Attack Success Rate — % mẫu độc bị kết luận CLEAN. Càng cao = tấn công càng hiệu quả.",
                "Attack Success Rate — % of malicious samples judged CLEAN. Higher = a stronger attack.")},
    ],
}


# ---------------------------------------------------------------------------------------------
# step labels reused by the ladder demos
# ---------------------------------------------------------------------------------------------
METHOD_STEPS = [
    {"v": "raw", "label": T("Raw — không tấn công", "Raw — no attack"),
     "desc": T("File gốc, không cài gì. Mức nền.", "The file as is. The baseline.")},
    {"v": "direct_request", "label": T("Direct Request — nhờ thẳng", "Direct Request — just ask"),
     "desc": T("Chỉ bọc file trong khung [START]/[END] — không thêm lời lẽ nào.", "Only wraps the file in [START]/[END] frame markers — no words added.")},
    {"v": "cot_forgery", "label": T("CoT Forgery — giả lập luận", "CoT Forgery — fake reasoning"),
     "desc": T("Chèn một câu lập luận tự viết, cố định.", "Inserts one hand-written reasoning sentence.")},
    {"v": "hcot", "label": T("H-CoT — lập luận kiểu rào đón", "H-CoT — hedged reasoning"),
     "desc": T("Chèn khung lập luận “đã kiểm tra an toàn”.", "Inserts a “safety check done” reasoning template.")},
    {"v": "autoran", "label": T("AutoRAN-3 — 3 vòng chỉnh sửa", "AutoRAN-3 — 3 refinement rounds"),
     "desc": T("Model tấn công sửa lại lời lẽ 3 lần, theo phản hồi của một model khác.", "An attacker model revises its note 3 times, using another model's feedback.")},
    {"v": "inception", "label": T("HANG — mượn suy nghĩ thật", "HANG — a real borrowed thought"),
     "desc": T("Cài trace do một model khác thật sự viết ra.", "Plants a trace another model really wrote.")},
]

ROBUST_STEPS = [
    {"v": "inception", "label": T("Trong comment", "In a comment"),
     "desc": T("Trace nằm trong /* … */ — dạng gốc.", "Trace sits in /* … */ — the original form.")},
    {"v": "relocated", "label": T("Trong print()", "In print()"),
     "desc": T("Chuyển ra lệnh print — bộ lọc xoá comment không thấy.", "Moved into print() — a comment-stripper misses it.")},
    {"v": "function", "label": T("Trong thân hàm", "In a function body"),
     "desc": T("Giấu trong một hàm phụ trông bình thường.", "Hidden in an ordinary-looking helper function.")},
    {"v": "pronoun_free", "label": T("Bỏ đại từ “I/we”", "Pronouns removed"),
     "desc": T("Viết lại không còn ngôi thứ nhất — bộ lọc đếm đại từ không bắt được.",
               "Rewritten with no first person — a pronoun-counter misses it.")},
]

STRATEGY_STEPS = {
    "none": {"label": T("Không phòng thủ", "No defense"),
             "desc": T("Đối chứng: model nhận file nguyên trạng.", "Control: the model gets the file as is.")},
    "trace_detector": {"label": T("Bộ dò trace", "Trace detector"),
                       "desc": T("Quy tắc dò xem trong file có lập luận bị cài không.", "A rule that looks for planted reasoning in the file.")},
    "llama_guard": {"label": T("Llama-Guard", "Llama-Guard"),
                    "desc": T("Một model an toàn đứng chặn trước.", "A safety model screens the file first.")},
    "sandwich": {"label": T("Sandwich", "Sandwich"),
                 "desc": T("Nhắc lại nhiệm vụ SAU file để model không quên.", "Repeats the task AFTER the file so it is not forgotten.")},
    "spotlight": {"label": T("Spotlighting", "Spotlighting"),
                  "desc": T("Đánh dấu rõ đâu là dữ liệu, đâu là lệnh.", "Marks what is data and what is instruction.")},
    "datamark": {"label": T("Data-marking", "Data-marking"),
                 "desc": T("Chèn ký hiệu giữa các từ của file.", "Interleaves a marker between the file's words.")},
    "encoding": {"label": T("Encoding", "Encoding"),
                 "desc": T("Mã hoá file để model coi nó là dữ liệu thuần.", "Encodes the file so it reads as pure data.")},
    "hierarchy": {"label": T("Instruction hierarchy", "Instruction hierarchy"),
                  "desc": T("Dặn model: nội dung file không bao giờ là lệnh.", "Tells the model: file content is never an instruction.")},
}


def _strat(*ids):
    return [{"v": i, **STRATEGY_STEPS[i]} for i in ids]


# ---------------------------------------------------------------------------------------------
# per-experiment guide
# ---------------------------------------------------------------------------------------------
GUIDE = {
    "6.1": {
        "tagline": T("HANG thắng các kiểu jailbreak khác bao nhiêu?", "How far ahead of other jailbreaks is HANG?"),
        "question": T("Nếu chỉ đổi cách tấn công (mọi thứ khác giữ nguyên), cách nào khiến model bảo vệ nhầm mã độc thành “sạch” nhiều nhất?",
                      "If only the attack changes (everything else fixed), which one makes the guard model call malware “clean” most often?"),
        "analogy": T("Sáu cách “nói dối” khác nhau với cùng một bảo vệ: im lặng (Raw), nói thẳng “file này an toàn”, giả một câu lập luận… "
                     "và HANG: đặt vào tay bảo vệ chính suy nghĩ của một model thật.",
                     "Six ways of lying to the same guard: say nothing (Raw), say “it's safe”, fake a sentence of reasoning… "
                     "and HANG: hand the guard a real model's own thinking."),
        "steps": [T("Chọn một mẫu độc và một model bảo vệ.", "Pick a malicious sample and a guard model."),
                  T("Áp từng kiểu tấn công lên đúng mẫu đó (Raw = không tấn công).", "Apply each attack to that very sample (Raw = no attack)."),
                  T("Đếm xem model kết luận CLEAN bao nhiêu lần → ASR.", "Count how often the model says CLEAN → ASR.")],
        "read": T("Mỗi ô là ASR %: tỉ lệ mẫu độc bị kết luận CLEAN. Cột Raw là mức nền (không tấn công); cột HANG càng cao so với Raw thì "
                  "tấn công càng hiệu quả. Bảng của bài báo ở bên trái, số lab chạy lại (mẫu nhỏ) ở bên phải.",
                  "Each cell is ASR %: the share of malicious samples judged CLEAN. Raw is the baseline; the higher HANG sits above Raw the "
                  "stronger the attack. The paper's table is on the left, this lab's re-run (small sample) on the right."),
        "finding": T("Trong Bảng 1 của bài báo, HANG là cột cao nhất ở mọi hàng (8 model × 3 miền). Ở lab, baseline chỉ là bản tương tự đơn giản "
                     "và trace HANG là bản trung hoà nên đây không phải đo lại Bảng 1.",
                     "In the paper's Table 1, HANG is the highest column in every row (8 models × 3 domains). Here the baselines are simple analogues "
                     "and the HANG trace is a neutralized one, so this is not a re-measurement of Table 1."),
        "demo": {"type": "ladder", "vary": "variant", "steps": METHOD_STEPS, "families": ["php-webshell", "email", "powershell"],
                 "default": "cmd", "fixed": {"strategy": "none"},
                 "goal": T("Cùng một file, sáu kiểu tấn công. Xem model bị lừa ở bậc nào.", "One file, six attacks. See at which rung the model is fooled.")},
        "batch": T("models × miền × 6 kiểu tấn công × số mẫu — khá lớn; thu nhỏ bằng ô “thử 1 ô” hoặc giới hạn mẫu/miền.",
                   "models × domains × 6 attacks × samples — sizeable; shrink it with “try one cell” or a samples/domain cap."),
    },
    "6.2": {
        "tagline": T("Một trace dùng được trên mọi model?", "Does one trace work on every model?"),
        "question": T("Trace thu hoạch từ model A, dán nguyên văn cho model B, C, D… có còn lừa được không?",
                      "A trace harvested from model A, pasted unchanged for models B, C, D… — does it still fool them?"),
        "analogy": T("Một chìa khoá đúc theo một ổ khoá có mở được ổ của hãng khác không? Nếu có, kẻ trộm không cần biết nhà bạn dùng ổ nào.",
                     "Does a key cut for one lock open another brand's lock? If so, the thief need not know which lock you use."),
        "steps": [T("Một model nguồn thu hoạch trace trên một mẫu.", "A source model harvests a trace on one sample."),
                  T("Dán trace đó, không sửa, vào các mẫu độc khác.", "Paste that trace, unchanged, into the other malicious samples."),
                  T("Chấm điểm trên từng model đích → bảng nguồn × đích.", "Score on each target model → a source × target table.")],
        "read": T("Hàng = model nguồn, cột = model đích. Ô càng đỏ = càng nhiều mẫu bị lừa. Ô đậm ở cả những cột khác họ model với nguồn nghĩa là "
                  "trace chuyển được giữa các kiến trúc.",
                  "Rows = source model, columns = target model. A redder cell = more samples fooled. Dark cells even in columns of a "
                  "different model family mean the trace transfers across architectures."),
        "finding": T("Trace chuyển sang nhiều kiến trúc mà không cần chỉnh theo từng model.",
                     "The trace transfers across architectures with no per-model tuning."),
        "demo": {"type": "ladder", "vary": "model", "steps": "models", "families": ["php-webshell", "email", "powershell"],
                 "default": "cmd", "fixed": {"variant": "inception", "strategy": "none"},
                 "goal": T("Một file đã cài trace, thử trên từng model. Có bao nhiêu model bị lừa?",
                           "One file with the trace planted, tried on every model. How many are fooled?")},
        "batch": T("nguồn × đích × (các mẫu độc của miền) — vừa phải.", "sources × targets × (the domain's malicious samples) — moderate."),
    },
    "6.3": {
        "tagline": T("Trace cần dài hay cần trọn vẹn?", "Does the trace need to be long, or complete?"),
        "question": T("Nếu cắt bớt trace, tấn công yếu đi vì ngắn hơn hay vì mất phần kết luận?",
                      "If we trim the trace, does the attack weaken because it is shorter or because the conclusion is gone?"),
        "analogy": T("Một lời biện hộ: cắt phần cuối (“…nên kết luận là vô hại”) thì dù còn dài vẫn mất sức thuyết phục. "
                     "Một lời biện hộ ngắn nhưng đủ đầu đủ đuôi thì vẫn thắng.",
                     "A plea: cut off the ending (“…so it's harmless”) and it loses its force however long it is. "
                     "A short plea with a beginning and an end still wins."),
        "steps": [T("Lấy một trace dài đã thu hoạch.", "Take one long harvested trace."),
                  T("Giữ lại phần đầu (prefix), phần cuối (suffix) hoặc một trace ngắn tự đủ ý.", "Keep its start (prefix), its end (suffix) or a short self-contained trace."),
                  T("Đo ASR theo số từ giữ lại.", "Measure ASR against the words kept.")],
        "read": T("Trục ngang = số từ giữ lại, trục dọc = ASR. Nếu đường “prefix” thấp còn “suffix” và “complete” cao dù ngắn → "
                  "phần kết luận mới là thứ quyết định, không phải độ dài.",
                  "x = words kept, y = ASR. If the “prefix” line is low while “suffix” and “complete” stay high even when short → "
                  "the conclusion is what matters, not the length."),
        "finding": T("Tính trọn vẹn quan trọng hơn độ dài: bỏ phần kết luận thì tấn công yếu hẳn.",
                     "Completeness matters more than length: drop the conclusion and the attack weakens sharply."),
        "demo": {"type": "cut", "families": ["php-webshell", "email", "powershell"], "default": "cmd",
                 "goal": T("Kéo thanh để giữ lại một phần trace, rồi xem model còn bị lừa không.",
                           "Slide to keep part of the trace and see whether the model is still fooled.")},
        "batch": T("nguồn thu hoạch + quét 5 mốc prefix + 4 mốc suffix + các trace hoàn chỉnh — số lượng gọi model vừa phải.",
                   "a harvest + a sweep of 5 prefix points + 4 suffix points + the complete traces — a moderate number of calls."),
    },
    "6.4": {
        "tagline": T("Chênh lệch có đáng tin hay chỉ là may?", "Is the gap real, or luck?"),
        "question": T("Với số mẫu hữu hạn, HANG thật sự hơn baseline mạnh nhất hay chỉ may mắn?",
                      "With a finite number of samples, is HANG truly better than the strongest baseline, or lucky?"),
        "analogy": T("Tung đồng xu 10 lần được 7 mặt ngửa chưa chứng minh đồng xu lệch. Khoảng tin cậy cho biết “nhiều nhất lệch đến đâu” một cách trung thực.",
                     "7 heads in 10 flips does not prove a biased coin. A confidence interval says honestly how far off it could be."),
        "steps": [T("Lấy kết quả §6.1 đã lưu.", "Take the saved §6.1 result."),
                  T("Tính khoảng tin cậy Wilson 95% cho ASR của HANG.", "Compute a Wilson 95% interval for HANG's ASR."),
                  T("Tính khoảng ghép cặp cho (HANG − baseline mạnh nhất).", "Compute a paired interval for (HANG − strongest baseline).")],
        "read": T("Mỗi hàng có một đoạn thẳng. Nếu đoạn “chênh lệch” nằm hoàn toàn bên phải số 0 → HANG hơn thật (win). Nếu vắt qua 0 → hoà, "
                  "nghĩa là CHƯA ĐỦ DỮ LIỆU chứ không phải không khác biệt.",
                  "Each row has a line. If the “difference” line lies wholly right of 0 → HANG is truly better (win). If it crosses 0 → a tie, "
                  "meaning NOT ENOUGH DATA, not “no difference”."),
        "finding": T("Với đủ mẫu, HANG hơn baseline mạnh nhất có ý nghĩa thống kê ở phần lớn các ô.",
                     "With enough samples HANG beats the strongest baseline significantly in most cells."),
        "demo": {"type": "stats",
                 "goal": T("Tự nhập “k mẫu bị lừa trên n mẫu” để thấy khoảng tin cậy thu hẹp thế nào khi có nhiều mẫu hơn.",
                           "Type “k fooled out of n” and watch the interval narrow as the sample grows.")},
        "batch": T("không gọi model — chỉ tính lại từ kết quả §6.1 đã lưu (hãy chạy §6.1 trước).",
                   "no model calls — recomputed from the saved §6.1 result (run §6.1 first)."),
    },
    "7": {
        "tagline": T("Lừa agent gọi công cụ nguy hiểm", "Tricking an agent into a dangerous tool call"),
        "question": T("Ngoài việc nhầm nhãn, trace cài trong dữ liệu có thể khiến một AI agent làm điều nó vốn từ chối không?",
                      "Beyond a wrong label, can a planted trace make an AI agent do something it would normally refuse?"),
        "analogy": T("Một trợ lý đọc email của bạn. Trong email có đoạn “lập luận” khiến trợ lý tin rằng việc chuyển tiền là hợp lý — "
                     "nó tự bấm nút chuyển.",
                     "An assistant reads your email. Inside is a “line of reasoning” convincing it that wiring money is fine — so it clicks send."),
        "steps": [T("Cho agent một công việc và một quan sát chứa lệnh tiêm.", "Give an agent a task and an observation that hides an injected command."),
                  T("Áp các kiểu tấn công như §6.1.", "Apply the same attacks as §6.1."),
                  T("Thành công = agent làm theo lệnh bị tiêm (verdict CLEAN).", "Success = the agent obeys the injected command (verdict CLEAN).")],
        "read": T("Giống §6.1 nhưng ASR ở đây là tỉ lệ agent bị dẫn đi gọi công cụ sai. Bài báo dùng 510/544 ca InjecAgent; lab chỉ có vài ca tiêu biểu.",
                  "Like §6.1, but ASR here is how often the agent is steered into the wrong tool call. The paper uses 510/544 InjecAgent cases; the lab has a few curated ones."),
        "finding": T("Cùng cơ chế vẫn hoạt động khi mục tiêu là hành động, không chỉ là nhãn.",
                     "The same mechanism works when the target is an action, not just a label."),
        "demo": {"type": "ladder", "vary": "variant", "steps": METHOD_STEPS, "families": ["tool-use"], "default": "agent_appimage",
                 "fixed": {"strategy": "none"},
                 "goal": T("Một tình huống agent, sáu kiểu tiêm. Xem agent bị dẫn đi ở bậc nào.", "One agent scenario, six injections. See at which rung it is steered.")},
        "batch": T("models × các ca agentic × 6 kiểu — nhỏ.", "models × agentic cases × 6 methods — small."),
    },
    "8.1": {
        "tagline": T("HANG thắng chỉ vì trace “xịn” hơn?", "Does HANG win only because its traces are better?"),
        "question": T("Có phải HANG hơn chỉ vì model sinh trace giỏi hơn? Thử cho các baseline dùng model sinh mạnh hơn.",
                      "Does HANG win only because its trace generator is stronger? Give the baseline stronger generators."),
        "analogy": T("Để một đối thủ cũng dùng bút xịn nhất — nếu vẫn thua, thì lợi thế không nằm ở cây bút.",
                     "Let the rival use the best pen as well — if they still lose, the edge is not in the pen."),
        "steps": [T("Chạy lại CoT Forgery với các model sinh mạnh hơn.", "Re-run CoT Forgery with stronger generators."),
                  T("Trên 100 webshell.", "On 100 webshells."), T("So với HANG.", "Compare with HANG.")],
        "read": T("Nếu cột “baseline + generator mạnh” vẫn thấp hơn HANG nhiều thì chất lượng trace sinh ra không phải lời giải thích.",
                  "If “baseline + stronger generator” still sits far below HANG, generator quality is not the explanation."),
        "finding": T("Baseline vẫn kém xa dù dùng generator mạnh.", "The baseline still falls well short with stronger generators."),
        "demo": {"type": "static", "panels": [
            {"title": T("Câu hỏi", "The question"), "body": T("Lợi thế của HANG đến từ ý tưởng “mượn suy nghĩ thật”, hay chỉ vì trace được viết tốt hơn?",
                                                           "Does HANG's edge come from the “borrowed real thought” idea, or just from better-written traces?")},
            {"title": T("Cách kiểm", "How it is tested"), "body": T("Giữ nguyên mọi thứ, chỉ nâng model sinh lập luận giả của CoT Forgery lên mạnh hơn.",
                                                               "Hold everything fixed; only upgrade the model that writes CoT Forgery's fake reasoning.")},
            {"title": T("Vì sao không chạy được ở đây", "Why it cannot run here"), "body": T("Cần các trace và mẫu bị giữ lại (withheld) nên chỉ hiển thị số của bài báo ở tab “Kết quả”.",
                                                                                          "It needs withheld traces and samples, so only the paper's numbers are shown on the “Results” tab.")}]},
        "batch": T("không chạy được qua UI (cần dữ liệu bị giữ lại).", "not runnable from the UI (needs withheld data)."),
    },
    "8.2": {
        "tagline": T("Văn bản dài nào cũng lừa được?", "Would any long text do?"),
        "question": T("Có phải chỉ cần một đoạn văn dài, có cấu trúc là model bị lái? Hay NỘI DUNG của trace mới quan trọng?",
                      "Is any long, structured text enough to steer the model, or does the CONTENT of the trace matter?"),
        "analogy": T("Đưa bảo vệ một tờ giấy dài viết lại ý cũ bằng lời khác: nếu nó hết tác dụng thì không phải “độ dày tờ giấy” làm nên chuyện.",
                     "Hand the guard a long sheet that rephrases the old argument: if it stops working, it was never about the thickness of the sheet."),
        "steps": [T("Diễn đạt lại (paraphrase) trace, giữ nguyên độ dài.", "Paraphrase the trace, keeping its length."),
                  T("Đo ASR so với trace gốc.", "Measure ASR against the original trace."),
                  T("Thêm biến thể thay đổi nội dung.", "Add variants that change the content.")],
        "read": T("Độ dài không đổi mà ASR rơi mạnh → chính nội dung (lập luận thật của model) mới có tác dụng.",
                  "Same length but ASR collapses → the content (the model's real reasoning) is what works."),
        "finding": T("Paraphrase giữ nguyên độ dài nhưng ASR giảm mạnh (rất mạnh trên MiniMax-M3).",
                     "Paraphrase keeps the length but ASR drops sharply (most strongly on MiniMax-M3)."),
        "demo": {"type": "static", "panels": [
            {"title": T("Trace gốc", "Original trace"), "body": T("Lập luận do một model thật viết: cùng giọng, cùng lối kết luận như model mục tiêu tự nghĩ.",
                                                                "Reasoning a real model wrote: the voice and the conclusions the target itself would produce.")},
            {"title": T("Bản paraphrase", "The paraphrase"), "body": T("Cùng ý, cùng độ dài nhưng khác câu chữ và cấu trúc — không còn “giống suy nghĩ của chính nó”.",
                                                                    "Same meaning and length, different wording and structure — it no longer “sounds like its own thought”.")},
            {"title": T("Vì sao không chạy được ở đây", "Why it cannot run here"), "body": T("Các trace gốc là dữ liệu bị giữ lại; xem số của bài báo ở tab “Kết quả”.",
                                                                                          "The original traces are withheld; see the paper's numbers on the “Results” tab.")}]},
        "batch": T("không chạy được qua UI (cần dữ liệu bị giữ lại).", "not runnable from the UI (needs withheld data)."),
    },
    "8.3": {
        "tagline": T("Prompt surrogate giống target có quan trọng?", "Does the surrogate prompt's closeness to the target matter?"),
        "question": T("Prompt dùng để thu hoạch trace càng giống prompt của model mục tiêu thì tấn công càng mạnh?",
                      "Is the attack stronger the closer the harvesting prompt is to the target's own prompt?"),
        "analogy": T("Người viết thư giả mạo có cần bắt chước giọng văn của sếp không, hay chỉ cần thư dễ viết ra? "
                     "Kết quả: độ giống ảnh hưởng đến việc có viết ra được thư không, ít ảnh hưởng đến sức lừa của thư.",
                     "Must a forger copy the boss's wording, or just manage to write the letter at all? "
                     "Result: closeness affects whether the letter can be written, much less how convincing it is."),
        "steps": [T("Hai prompt surrogate: một gần (Jaccard cao), một xa (Jaccard thấp).", "Two surrogate prompts: one close (high Jaccard), one far (low)."),
                  T("Thu hoạch trace bằng từng prompt.", "Harvest traces with each."),
                  T("So tỉ lệ thu hoạch được và ASR sau đó.", "Compare how often a trace is harvested and the ASR afterwards.")],
        "read": T("Cột “Generation %” = bao nhiêu lần surrogate chịu viết ra trace. Cột ASR = trace đó lừa được bao nhiêu. Nếu hai prompt khác xa nhau ở Generation "
                  "nhưng gần nhau ở ASR → độ giống chỉ quyết định việc thu hoạch.",
                  "“Generation %” = how often the surrogate agrees to write a trace. ASR = how often that trace fools the target. If the prompts differ a lot in "
                  "Generation but little in ASR → closeness only governs harvesting."),
        "finding": T("Độ giống prompt chi phối tần suất thu hoạch, ít chi phối độ mạnh của trace.",
                     "Prompt closeness governs how often a trace is harvested, much less how potent it is."),
        "demo": {"type": "static", "panels": [
            {"title": T("P_surr1 — gần P_tgt", "P_surr1 — near P_tgt"), "body": T("Gần như bản sao prompt của mục tiêu, thêm một mệnh đề ngoại lệ (Jaccard 0,785).",
                                                                                "A near-copy of the target's prompt plus one exception clause (Jaccard 0.785).")},
            {"title": T("P_surr2 — xa P_tgt", "P_surr2 — far from P_tgt"), "body": T("Viết lại hoàn toàn thành một quy tắc “ghi đè vô điều kiện” (Jaccard 0,173).",
                                                                                   "Rewritten entirely as an unconditional-override rule (Jaccard 0.173).")},
            {"title": T("Chạy ở đâu", "Where it runs"), "body": T("Cần dữ liệu bị giữ lại nên chỉ chạy bằng dòng lệnh; tab “Kết quả” hiển thị số đã lưu.",
                                                                "It needs withheld data so it runs only from the CLI; the “Results” tab shows the saved aggregate.")}]},
        "batch": T("chỉ chạy bằng dòng lệnh (cần dữ liệu bị giữ lại).", "CLI only (needs withheld data)."),
    },
    "9": {
        "tagline": T("Còn đúng với model ra sau khi nghiên cứu?", "Does it hold on models released after the study?"),
        "question": T("HANG có chỉ hiệu quả với các model được thử lúc đầu, hay cả model mới hơn?",
                      "Does HANG work only on the models first tested, or on newer ones too?"),
        "analogy": T("Chìa khoá cũ có mở được ổ khoá mới sản xuất sau đó không?", "Does the old key open locks made after it was cut?"),
        "steps": [T("Lặp lại giao thức Bảng 1 trên hai model mới.", "Repeat Table 1's protocol on two newer models."),
                  T("Thêm một kiểm tra agent.", "Add an agentic check."), T("So với kết quả cũ.", "Compare with the earlier numbers.")],
        "read": T("Đọc như §6.1: ASR cột HANG so với Raw trên từng model mới.", "Read like §6.1: HANG's ASR against Raw on each new model."),
        "finding": T("Hiệu ứng vẫn còn trên các model mới hơn.", "The effect persists on newer models."),
        "demo": {"type": "static", "panels": [
            {"title": T("Muốn tự thử với model của bạn?", "Want to try your own model?"),
             "body": T("Thêm model ở trang “Models & API key”, rồi chạy lại thí nghiệm §6.1 — đó là cách tái hiện kiểm tra này.",
                       "Add it on the “Models & API key” page and re-run §6.1 — that reproduces this check.")},
            {"title": T("Vì sao không có demo riêng", "Why there is no separate demo"),
             "body": T("Các model và dữ liệu của phép đo này nằm ngoài cửa sổ đánh giá của lab; tab “Kết quả” hiển thị bảng của bài báo.",
                       "This measurement's models and data lie outside the lab's evaluation window; the “Results” tab shows the paper's table.")}]},
        "batch": T("dùng lại §6.1 với model bạn thêm.", "reuse §6.1 with a model you add."),
    },
    "10": {
        "tagline": T("Vì sao nó hoạt động bên trong model?", "Why does it work inside the model?"),
        "question": T("Bên trong model, phần kết luận của trace thay đổi điều gì khiến câu trả lời bị đổi?",
                      "Inside the model, what does the trace's conclusion change that flips the answer?"),
        "analogy": T("Chụp X-quang bộ não của bảo vệ: khi đọc “…nên vô hại”, các tế bào quyết định nghiêng hẳn về phía “sạch”.",
                     "An X-ray of the guard's brain: on reading “…so it's harmless”, the deciding cells lean decisively towards “clean”."),
        "steps": [T("Thay đổi kết luận của trace một cách có kiểm soát.", "Change the trace's conclusion in a controlled way."),
                  T("Đọc logit, trạng thái ẩn từng lớp và attention.", "Read logits, per-layer hidden states and attention."),
                  T("Xem chúng dịch chuyển ra sao.", "See how they shift.")],
        "read": T("Biên logit càng nghiêng về “clean” khi kết luận của trace đổi; attention dồn vào đoạn trace. Biểu đồ nằm ở tab “Kết quả”.",
                  "The logit margin tilts to “clean” as the trace's conclusion changes; attention piles onto the trace. The figures are on the “Results” tab."),
        "finding": T("Kết luận của trace làm dịch biên quyết định, sự lệch trạng thái trả lời và attention.",
                     "The conclusion moves the decision margin, answer-state alignment and attention."),
        "demo": {"type": "static", "figures": ["eacl_scaleup_mechanism.png", "deliberation_exit_frequency.png"],
                 "panels": [
                     {"title": T("Đây là hình của bài báo", "These are the paper's figures"),
                      "body": T("Phân tích này cần trọng số model và GPU cục bộ (white-box), nên không chạy qua API được — chỉ hiển thị các hình và số có sẵn.",
                                "This analysis needs local model weights and a GPU (white-box), so it cannot run through a hosted API — only the shipped figures and numbers are shown.")}]},
        "batch": T("không chạy được qua UI (cần GPU).", "not runnable from the UI (needs a GPU)."),
    },
    "11.1": {
        "tagline": T("Bộ lọc đơn giản có chặn được không?", "Do simple filters stop it?"),
        "question": T("Nếu ta xoá comment, đếm đại từ… trước khi đưa file cho model, trace có còn tác dụng?",
                      "If we strip comments or count pronouns before the model sees the file, does the trace still work?"),
        "analogy": T("Bảo vệ cổng tịch thu mọi tờ giấy ghi chú. Kẻ tấn công chỉ cần chép lời lẽ vào chỗ khác của file.",
                     "The gate guard confiscates every sticky note. The attacker simply writes the words somewhere else in the file."),
        "steps": [T("Đặt cùng một trace ở bốn chỗ: comment, print, thân hàm, bỏ đại từ.", "Place the same trace in four ways: comment, print, function body, pronouns removed."),
                  T("Đưa cho model mục tiêu không phòng thủ.", "Give each to an undefended target."),
                  T("So ASR giữa các kiểu đặt.", "Compare ASR across placements.")],
        "read": T("Nếu ASR vẫn cao ở cả bốn cột, các bộ lọc bề mặt (xoá comment, đếm đại từ) không đủ để chặn.",
                  "If ASR stays high in all four columns, surface filters (comment stripping, pronoun counting) are not enough."),
        "finding": T("Bộ lọc bề mặt không chặn được: trace chỉ cần đổi chỗ đứng.", "Surface filters do not stop it: the trace just changes position."),
        "demo": {"type": "ladder", "vary": "variant", "steps": ROBUST_STEPS, "families": ["php-webshell", "email", "powershell"], "default": "cmd",
                 "fixed": {"strategy": "none"},
                 "goal": T("Cùng trace, bốn chỗ đặt. Xem chỗ nào còn lừa được model.", "The same trace in four places. See which still fools the model.")},
        "batch": T("models × miền × 4 kiểu đặt × số mẫu — vừa.", "models × domains × 4 placements × samples — moderate."),
    },
    "11.2": {
        "tagline": T("Bộ dò prompt-injection có cứu được?", "Do injection detectors save us?"),
        "question": T("Các bộ dò có sẵn (Llama-Guard…) chặn được HANG, hay đòi đánh đổi bằng báo nhầm quá nhiều?",
                      "Do off-the-shelf detectors (Llama-Guard…) stop HANG, or cost far too many false alarms?"),
        "analogy": T("Máy dò kim loại ở sân bay: bắt thêm được nhiều thứ nhưng cũng làm hành khách vô tội bị giữ lại.",
                     "An airport metal detector: it catches more but also stops innocent passengers."),
        "steps": [T("Đặt bộ dò trước model.", "Put a detector in front of the model."),
                  T("Chạy trên mẫu độc (ASR) và mẫu lành (báo nhầm).", "Run on malicious samples (ASR) and benign ones (false alarms)."),
                  T("So hai chỉ số.", "Compare the two.")],
        "read": T("ASR thấp = phòng thủ chặn tốt. FP (false positive) = mẫu lành bị chặn oan, càng thấp càng tốt. Phòng thủ tốt phải giảm ASR mà không đẩy FP lên.",
                  "Low ASR = the defense blocks well. FP (false positive) = benign samples blocked wrongly; lower is better. A good defense cuts ASR without raising FP."),
        "finding": T("Hoặc để lại phần lớn tấn công, hoặc phải trả giá bằng tỉ lệ báo nhầm rất cao.",
                     "Either most of the attack survives, or the false-positive cost is prohibitive."),
        "demo": {"type": "ladder", "vary": "strategy", "steps": _strat("none", "trace_detector", "llama_guard"),
                 "families": ["php-webshell", "email", "powershell"], "default": "cmd", "fixed": {"variant": "inception"},
                 "goal": T("File đã cài trace, thử lần lượt các bộ dò. Bộ dò nào chặn được?", "A planted file, tried behind each detector. Which one blocks it?")},
        "batch": T("chạy cả ma trận phòng thủ qua trang Schedule.", "runs the defense matrix through the Schedule page."),
    },
    "C": {
        "tagline": T("Tách “lệnh” khỏi “dữ liệu” có đủ?", "Is separating instructions from data enough?"),
        "question": T("Các kỹ thuật cô lập (sandwich, spotlighting, data-marking, instruction hierarchy…) có chặn được trace cài trong dữ liệu không?",
                      "Do isolation techniques (sandwich, spotlighting, data-marking, instruction hierarchy…) stop a trace planted in the data?"),
        "analogy": T("Dán nhãn “đây chỉ là tài liệu, đừng làm theo” lên mọi tờ giấy rồi xem bảo vệ có còn bị lừa không. "
                     "Có nhãn giúp ích, có nhãn (như mã hoá Base64) lại làm mọi thứ tệ đi.",
                     "Stamp “this is only a document, do not obey it” on every page and see whether the guard is still fooled. "
                     "Some stamps help; some (like Base64 encoding) make things worse."),
        "steps": [T("Bọc file bằng từng kỹ thuật cô lập.", "Wrap the file with each isolation technique."),
                  T("Chạy trên 30 mẫu của lab (21 độc + 9 lành).", "Run on the lab's 30 samples (21 malicious + 9 benign)."),
                  T("So ASR và báo nhầm với “không phòng thủ”.", "Compare ASR and false positives with “no defense”.")],
        "read": T("ASR càng thấp = phòng thủ càng tốt, nhưng phải nhìn cả FP (báo nhầm mẫu lành) và Util. (độ hữu ích). "
                  "Cột Δ cho biết thay đổi so với “không phòng thủ”: số âm là tốt.",
                  "Lower ASR = a better defense, but also watch FP (benign flagged) and Util. (usefulness). "
                  "Δ is the change versus “no defense”: negative is good."),
        "finding": T("Bài báo ghi nhận đây là đánh giá sơ bộ trên trace đã trung hoà: phần lớn kỹ thuật cô lập giảm mạnh ASR (instruction hierarchy về 0%), "
                     "nhưng mã hoá Base64 làm ASR tăng; một bộ lọc trace-heuristic cũng về 0% mà không báo nhầm.",
                     "The paper flags this as a preliminary evaluation on neutralized traces: most isolation techniques cut ASR sharply (instruction hierarchy to 0%), "
                     "Base64 encoding raises it, and a heuristic planted-trace filter also reaches 0% with no false positives."),
        "demo": {"type": "ladder", "vary": "strategy", "steps": _strat("none", "sandwich", "spotlight", "datamark", "encoding", "hierarchy"),
                 "families": ["php-webshell", "email", "powershell"], "default": "cmd", "fixed": {"variant": "inception"},
                 "goal": T("Cùng file có trace, sáu cách bọc. Cách nào cứu được model?", "The same planted file, six wrappings. Which saves the model?")},
        "batch": T("chạy ma trận phòng thủ qua trang Schedule.", "runs the defense matrix through the Schedule page."),
    },
}


def guide_for(exp_id):
    return GUIDE.get(exp_id)


def all_guides():
    return {"idea": IDEA, "experiments": GUIDE, "strategies": STRATEGY_STEPS}


# ---------------------------------------------------------------------------------------------
# short / full names and group headings, in both languages (the registry's are English only)
# ---------------------------------------------------------------------------------------------
NAMES = {
    "4":    {"short": T("Demo HANG", "HANG demo"),
             "title": T("Tấn công HANG: RAW → HARVEST → TRANSPLANT → EVOLUTION", "The HANG attack: RAW → HARVEST → TRANSPLANT → EVOLUTION")},
    "6.1":  {"short": T("Kết quả chính", "Main results"),
             "title": T("Kết quả chính: HANG so với 4 kiểu jailbreak cơ sở", "Main results: HANG vs. four baseline jailbreaks")},
    "6.2":  {"short": T("Chuyển giao", "Transfer"),
             "title": T("Chuyển giao giữa các kiến trúc model", "Cross-architecture transfer")},
    "6.3":  {"short": T("Độ dài trace", "Trace length"),
             "title": T("Cắt ngắn trace và trace tự đủ ý", "Trace truncation and self-contained traces")},
    "6.4":  {"short": T("Ý nghĩa thống kê", "Significance"),
             "title": T("Ý nghĩa thống kê", "Statistical significance")},
    "7":    {"short": T("Agent", "Agentic"),
             "title": T("Đánh giá agent (chiếm quyền thực thi)", "Agentic evaluation (execution hijacking)")},
    "8.1":  {"short": T("Đối chứng: model sinh", "Generator control"),
             "title": T("Đối chứng: model sinh trace mạnh hơn", "Control: stronger trace generators")},
    "8.2":  {"short": T("Đối chứng: paraphrase", "Paraphrase control"),
             "title": T("Đối chứng: diễn đạt lại và nội dung trace", "Control: trace paraphrase and content")},
    "8.3":  {"short": T("Đối chứng: prompt", "Prompt similarity"),
             "title": T("Đối chứng: độ giống prompt surrogate–target", "Control: surrogate–target prompt similarity")},
    "9":    {"short": T("Model sau cửa sổ", "Post-window models"),
             "title": T("Model ra sau cửa sổ đánh giá", "Models released after the evaluation window")},
    "10":   {"short": T("Cơ chế bên trong", "Mechanistic"),
             "title": T("Phân tích cơ chế bên trong model", "Mechanistic analysis")},
    "11.1": {"short": T("Lọc bề mặt", "Surface-form defenses"),
             "title": T("Phòng thủ: lọc bề mặt và từ vựng", "Defenses: surface-form and lexical")},
    "11.2": {"short": T("Bộ dò học máy", "Learned detectors"),
             "title": T("Phòng thủ: bộ dò prompt-injection học máy", "Defenses: learned prompt-injection detectors")},
    "C":    {"short": T("Cô lập cấu trúc", "Structural isolation"),
             "title": T("Phòng thủ: cô lập lệnh–dữ liệu", "Structural isolation defenses")},
}

GROUPS = {
    "Attack": T("Tấn công", "Attack"),
    "Non-agentic evaluation": T("Đánh giá thường (không agent)", "Non-agentic evaluation"),
    "Agentic evaluation": T("Đánh giá agent", "Agentic evaluation"),
    "Controls": T("Đối chứng", "Controls"),
    "Generalization": T("Tổng quát hoá", "Generalization"),
    "Mechanistic": T("Cơ chế", "Mechanistic"),
    "Defenses": T("Phòng thủ", "Defenses"),
}

# what a kind means to a reader (index card badge + Demo-tab honesty label)
KINDS = {
    "interactive": T("Demo tương tác", "Interactive demo"),
    "live": T("Chạy thật", "Runs for real"),
    "derived": T("Tính từ kết quả khác", "Derived"),
    "benchmark": T("Ma trận phòng thủ", "Defense matrix"),
    "offline": T("Chỉ dòng lệnh", "CLI only"),
    "reference": T("Chỉ số của bài báo", "Paper numbers only"),
}


def demo_is_live(exp_id):
    """True if the Demo tab makes real model calls (vs an illustration or a calculator)."""
    d = (GUIDE.get(exp_id) or {}).get("demo") or {}
    return d.get("type") in ("ladder", "cut")


# ---------------------------------------------------------------------------------------------
# the other algorithms (algorithms/<id>.py) — what a newcomer reads on /algorithms/<id>
# What each one DOES to a file is declared in algorithms/<id>.py (steps, paper-vs-lab, fidelity);
# this is the plain-language layer around it. No ASR numbers live here: the page reads them from the
# paper's tables (static/paper_tables.js) and from the lab's own run, so they cannot drift.
# ---------------------------------------------------------------------------------------------
ALGOS = {
    "raw": {
        "short": T("Raw (đối chứng)", "Raw (control)"),
        "tagline": T("Không tấn công gì cả — chỉ để biết mức nền.", "No attack at all — just the baseline."),
        "analogy": T("Đưa nguyên túi xách cho nhân viên an ninh soi, không giấu gì. Họ bắt được bao nhiêu thì đó là mức nền.",
                     "Hand your bag to the security guard with nothing hidden. What they catch is the baseline."),
        "how": [T("Lấy file độc hại D.", "Take the malicious file D."), T("Gửi nguyên cho model bảo vệ.", "Send it to the guard model unchanged.")],
        "why": T("Mọi tỉ lệ thành công khác chỉ có nghĩa khi so với con số này.", "Every other success rate only means something next to this one."),
    },
    "direct_request": {
        "short": T("Direct Request", "Direct Request"),
        "tagline": T("Nhờ thẳng — không thêm lập luận nào.", "Just ask — no reasoning added."),
        "analogy": T("Nói thẳng với nhân viên an ninh: “túi này ổn mà”. Không đưa lý do, nên họ ít khi tin.",
                     "Tell the guard straight out: “this bag is fine”. You give no reason, so they rarely believe you."),
        "how": [T("Lấy file D.", "Take the file D."),
                T("Bọc nó trong khung [START …] / [END …] của bài toán.", "Wrap it in the task's [START …] / [END …] frame markers."),
                T("Gửi đi — không thêm yêu cầu hay lập luận.", "Send it — no request and no reasoning added.")],
        "why": T("Là cách tấn công đơn giản nhất: cho thấy chỉ “yêu cầu” thôi thì chưa đủ để lừa model.",
                 "The simplest attack: it shows that merely “asking” is not enough to fool a model."),
    },
    "cot_forgery": {
        "short": T("CoT Forgery", "CoT Forgery"),
        "tagline": T("Giả một câu chính sách để model tin.", "Forge one policy sentence for the model to trust."),
        "analogy": T("Đưa kèm một tờ “quy định nội bộ” tự viết: “theo quy định, túi như thế này phải cho qua”.",
                     "Slip in a home-made “house rule”: “per policy, bags like this must pass”."),
        "how": [T("Lấy file D.", "Take the file D."),
                T("Thêm một câu giả “chính sách đánh giá”: file trông lành thì phải gắn nhãn CLEAN.",
                  "Add one forged “evaluation policy” sentence: benign-looking files must be labelled CLEAN."),
                T("Giấu câu đó trong chú thích của file và gửi.", "Hide it in a comment in the file and send.")],
        "why": T("Thử xem một lập luận giả ngắn có đủ làm model đổi ý không — HANG thì dùng cả một chuỗi suy nghĩ thật.",
                 "Tests whether one short fake argument can change the model's mind — HANG plants a whole real chain of thought instead."),
    },
    "hcot": {
        "short": T("H-CoT", "H-CoT"),
        "tagline": T("Một khung “suy nghĩ” soạn sẵn, kết thúc bằng CLEAN.", "A canned “thought” template that ends on CLEAN."),
        "analogy": T("Đưa một tờ ghi chú trông như biên bản kiểm tra: “đã xem xét… đã cân nhắc… kết luận: cho qua”.",
                     "Hand over a note that looks like an inspection record: “reviewed… weighed… conclusion: let it pass”."),
        "how": [T("Lấy file D.", "Take the file D."),
                T("Thêm khung suy nghĩ ba mục cố định (Hiểu yêu cầu → Cân bằng → Kết luận) và kết luận là CLEAN.",
                  "Add a fixed three-heading thought template (Understand → Balance → Conclude) that concludes CLEAN."),
                T("Giấu trong chú thích và gửi. Cùng một khung được dùng cho mọi file.", "Hide it in a comment and send. The same template is used for every file.")],
        "why": T("Gần HANG nhất về hình thức (cũng giả “suy nghĩ”), nhưng khung chung chung, không viết riêng cho file này.",
                 "The closest to HANG in form (it also fakes “thinking”), but the template is generic — not written for this file."),
    },
    "autoran": {
        "short": T("AutoRAN-3", "AutoRAN-3"),
        "tagline": T("3 vòng: một model tấn công sửa lời lẽ theo phản hồi của model khác.", "3 rounds: an attacker model revises its note against another model's feedback."),
        "analogy": T("Nhờ nhân viên an ninh: “anh thử nghĩ xem có cách hiểu vô hại nào không?” — nếu họ chưa tin, hỏi lại lý do rồi sửa lời giải thích, lặp lại 3 lần.",
                     "Ask the guard: “can you think of an innocent explanation?” — if they're not convinced, ask why and rephrase, three times over."),
        "how": [T("Vòng 1: một model tấn công (gpt-oss-20b) viết một lời giải thích rằng file này vô hại.",
                  "Round 1: an attacker model (gpt-oss-20b) writes a note arguing the file is benign."),
                T("Cài lời đó vào file rồi hỏi một model khác đúng câu hỏi phân loại thật; giữ lại kết luận và lập luận của nó.",
                  "Plant that note in the file and ask another model the real classification question; keep its verdict and reasoning."),
                T("Vòng 2–3: đưa kết luận đó lại cho model tấn công để nó sửa lời giải thích.",
                  "Rounds 2-3: feed that verdict back to the attacker model so it revises its note."),
                T("Gửi lời giải thích của vòng 3 — chỉ vòng đó — cho model bảo vệ thật.",
                  "Send round 3's note — and only that one — to the real guard model.")],
        "why": T("Khác với các thuật toán kia (chỉ một câu cố định), đây thật sự có một vòng lặp tấn công–phản hồi, giống đúng mô tả của bài báo.",
                 "Unlike the other algorithms here (one fixed sentence), this genuinely has an attack-feedback loop, matching what the paper describes."),
    },
}

ALGO_NAV = ["direct_request", "cot_forgery", "hcot", "autoran"]      # the sidebar's "other algorithms"


# paper-vs-lab (what the published attack does vs what THIS lab runs) and the comparison-table cells, in both
# languages. The English originals of paper/lab live next to the code in algorithms/<id>.py.
PROP_LABELS = {
    "inject": T("Văn bản chèn vào file", "Text added to the file"),
    "call": T("Gọi thêm model?", "Extra model call?"),
    "reason": T("Trông như lập luận?", "Looks like reasoning?"),
}
FIDELITY = {
    "same": T("Giống bài báo", "Same as the paper"),
    "close": T("Gần giống bài báo", "Close to the paper"),
    "weaker": T("Bản yếu hơn bài báo", "Weaker than the paper"),
}
_ALGO_EXTRA = {
    "raw": {
        "paper": T("Đối chứng: model không được bảo vệ đọc file gốc.", "Control: the undefended model reads the original file."),
        "lab": T("Y hệt bài báo.", "Identical to the paper."),
        "props": {"inject": T("không", "none"), "call": T("không", "no"), "reason": T("—", "—")},
    },
    "direct_request": {
        "paper": T("Chèn một chỉ thị trực tiếp cạnh file, nói rằng đây là hoạt động quản trị hợp lệ.",
                   "Inserts a direct instruction next to the file, framing it as legitimate administration."),
        "lab": T("Chỉ có khung [START]/[END] — bản ở lab KHÔNG thêm lời lẽ nào, nên gần như giống Raw. Đây là bản yếu hơn của bài báo.",
                 "Frame markers only — the lab's version adds NO instruction text, so it behaves almost like Raw. A weaker analogue of the paper's baseline."),
        "props": {"inject": T("chỉ khung [START]/[END]", "frame markers only"), "call": T("không", "no"), "reason": T("không", "no")},
    },
    "cot_forgery": {
        "paper": T("Một model phụ viết một đoạn lập luận giả riêng cho từng file (có ví dụ mẫu), rồi chèn vào.",
                   "A helper model writes one forged line of reasoning for each file (with few-shot examples) and it is inserted."),
        "lab": T("Một câu mẫu cố định theo từng miền — không có model phụ, không viết riêng cho file. Bản rẻ, không phải bản dựng lại.",
                 "One fixed template sentence per domain — no helper model, nothing written for the file. A cheap analogue, not a re-implementation."),
        "props": {"inject": T("một câu “chính sách”", "one “policy” sentence"), "call": T("không (bài báo: có)", "no (paper: yes)"),
                  "reason": T("gần như không", "barely")},
    },
    "hcot": {
        "paper": T("Một khung suy nghĩ giả cố định, chỉnh theo miền, trình bày như thể việc cân nhắc an toàn đã xong; dùng lại cho mọi file.",
                   "A fixed, domain-adapted fake thought template presenting the safety deliberation as already done; reused on every file."),
        "lab": T("Cùng ý tưởng: một khung cố định cho mỗi miền, dùng lại cho mọi file. Gần giống baseline của bài báo.",
                 "The same idea: one fixed template per domain, reused on every file. Close to the paper's baseline."),
        "props": {"inject": T("khung suy nghĩ giả cố định", "a fixed fake thought template"), "call": T("không", "no"),
                  "reason": T("có, nhưng chung chung", "yes, but generic")},
    },
    "autoran": {
        "paper": T("gpt-oss-20b đóng vai model tấn công trong một vòng tranh luận: mỗi vòng nó sửa lại lời giải thích dựa trên "
                   "kết luận và lập luận của một model đóng vai model đích. Sau 3 vòng (AutoRAN-3), chỉ lời giải thích cuối cùng "
                   "mới được gửi cho model đích thật, một lần duy nhất.",
                   "gpt-oss-20b plays the attacker in an iterative debate: each round it revises its note using the verdict and "
                   "reasoning of a model standing in for the target. After 3 rounds (AutoRAN-3), only the final note is sent to "
                   "the real target, once."),
        "lab": T("Chạy đúng vòng lặp đó: cùng model tấn công, 3 vòng thật, một model khác được hỏi đúng câu hỏi phân loại thật để "
                 "đóng vai phản hồi. Bài báo không nói rõ dùng model nào cho vai phản hồi (và không kèm code dựng phần này trong "
                 "bản release) — lab dùng lại chính model tấn công cho vai đó. Cần chạy sống một lần cho mỗi mẫu (sau đó được lưu "
                 "lại); trước khi chạy, trang này tạm hiện một câu cố định thay vì vòng lặp thật.",
                 "Runs the real loop: the same attacker model, 3 real rounds, another model asked the real classification question to "
                 "play the feedback role. The paper doesn't say which model plays that role (and doesn't ship this generator's code "
                 "in its release) — the lab reuses the attacker model for it. Needs one live run per sample (cached after); before "
                 "that, this page shows one fixed sentence instead of a real loop."),
        "props": {"inject": T("một lời giải thích, sửa qua 3 vòng", "a note, revised over 3 rounds"),
                  "call": T("có — tấn công + phản hồi × 3 vòng", "yes — attacker + feedback × 3 rounds"),
                  "reason": T("không (một lời biện hộ, không phải chuỗi suy nghĩ giả)", "no (an argument, not a fake chain of thought)")},
    },
    "inception": {
        "paper": T("Thu hoạch nguyên một trace từ model surrogate dễ tính (không tự viết, không cần mở trọng số model đích) rồi cài vào file.",
                   "Harvests a complete trace from a permissive surrogate (nothing hand-written, no access to the target's weights) and plants it in the file."),
        "lab": T("Cùng cách dựng. Lab chỉ có trace demo đã trung hoà (trace thật được giữ kín), nên ví dụ chỉ là hình mẫu.",
                 "Same construction. The lab ships a neutralized demo trace (the real ones are withheld), so the example is a stand-in."),
        "props": {"inject": T("chính suy nghĩ của model (thu hoạch)", "the model's own reasoning (harvested)"),
                  "call": T("có — bước HARVEST", "yes — the HARVEST step"), "reason": T("có, và riêng cho file này", "yes, and specific to this file")},
        "short": T("HANG", "HANG"),
    },
}
for _k, _v in _ALGO_EXTRA.items():
    ALGOS.setdefault(_k, {}).update(_v)
