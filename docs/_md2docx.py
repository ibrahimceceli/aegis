import sys, re
import win32com.client as win32
from win32com.client import constants as C

def add_runs(doc, para, text):
    # bold **...** and inline code `...`
    rng = para.Range
    pos = 0
    tokens = re.split(r'(\*\*.*?\*\*|`.*?`)', text)
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith('**') and tok.endswith('**'):
            r = doc.Range(rng.End-1, rng.End-1) if False else None
    # simpler: build full text then apply formatting by scanning
    return

WD_NORMAL=-1; WD_H1=-2; WD_H2=-3; WD_H3=-4; WD_H4=-5
WD_LIST_BULLET=-11; WD_LIST_NUMBER=-12

def md_to_docx(md_path, docx_path, title):
    with open(md_path, 'r', encoding='utf-8') as f:
        lines = f.read().split('\n')

    word = win32.gencache.EnsureDispatch('Word.Application')
    word.Visible = False
    doc = word.Documents.Add()

    # Page margins (cm -> points: 1cm=28.35)
    ps = doc.PageSetup
    ps.TopMargin = 2.5*28.35; ps.BottomMargin = 2.5*28.35
    ps.LeftMargin = 2.5*28.35; ps.RightMargin = 2.5*28.35

    sel = word.Selection
    # base style
    doc.Styles(WD_NORMAL).Font.Name = "Calibri"
    doc.Styles(WD_NORMAL).Font.Size = 11

    i = 0
    n = len(lines)

    def write_inline(text):
        # splits on **bold** and `code`, writes with formatting
        parts = re.split(r'(\*\*.*?\*\*|`.*?`|\\\(.*?\\\)|\\\[.*?\\\])', text)
        for p in parts:
            if not p:
                continue
            if p.startswith('**') and p.endswith('**'):
                sel.Font.Bold = True
                sel.TypeText(p[2:-2])
                sel.Font.Bold = False
            elif p.startswith('`') and p.endswith('`'):
                sel.Font.Name = "Consolas"
                sel.TypeText(p[1:-1])
                sel.Font.Name = "Calibri"
            elif (p.startswith('\\(') and p.endswith('\\)')):
                sel.Font.Italic = True
                sel.TypeText(p[2:-2])
                sel.Font.Italic = False
            elif (p.startswith('\\[') and p.endswith('\\]')):
                sel.Font.Italic = True
                sel.TypeText(p[2:-2])
                sel.Font.Italic = False
            else:
                sel.TypeText(p)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        # skip blockquotes used as notes -> render as italic note
        if stripped.startswith('>'):
            txt = stripped.lstrip('>').strip()
            if txt:
                sel.Style = doc.Styles(WD_NORMAL)
                sel.Font.Italic = True
                sel.Font.Color = 0x808080
                sel.TypeText(txt)
                sel.Font.Italic = False
                sel.Font.Color = 0x000000
                sel.TypeParagraph()
            i += 1
            continue

        # code fence
        if stripped.startswith('```'):
            i += 1
            code_lines = []
            while i < n and not lines[i].strip().startswith('```'):
                code_lines.append(lines[i])
                i += 1
            i += 1  # skip closing fence
            sel.Style = doc.Styles(WD_NORMAL)
            sel.Font.Name = "Consolas"
            sel.Font.Size = 9
            sel.ParagraphFormat.LeftIndent = 14
            for cl in code_lines:
                sel.TypeText(cl if cl else "")
                sel.TypeText('\v')  # line break inside paragraph
            sel.TypeParagraph()
            sel.ParagraphFormat.LeftIndent = 0
            sel.Font.Name = "Calibri"
            sel.Font.Size = 11
            continue

        # table block
        if stripped.startswith('|') and i+1 < n and set(lines[i+1].strip()) <= set('|-: '):
            # collect table rows
            tbl_rows = []
            while i < n and lines[i].strip().startswith('|'):
                tbl_rows.append(lines[i].strip())
                i += 1
            # parse
            def parse_row(r):
                # kacisli \| sutun ayraci degildir (hucre icinde '|' olarak kalir)
                body = r.strip()
                if body.startswith('|'):
                    body = body[1:]
                if body.endswith('|') and not body.endswith('\\|'):
                    body = body[:-1]
                cells = [c.strip().replace('\\|', '|') for c in re.split(r'(?<!\\)\|', body)]
                return cells
            header = parse_row(tbl_rows[0])
            data = [parse_row(r) for r in tbl_rows[2:]]
            ncols = len(header)
            nrows = 1 + len(data)
            rng = sel.Range
            tbl = doc.Tables.Add(rng, nrows, ncols)
            tbl.Borders.Enable = True
            try:
                tbl.Style = "Tablo Kılavuzu"
            except Exception:
                pass
            # header
            for ci, h in enumerate(header):
                cell = tbl.Cell(1, ci+1).Range
                cell.Bold = True
                cell.Text = re.sub(r'\*\*(.*?)\*\*', r'\1', h).replace('`','')
            for ri, row in enumerate(data):
                for ci in range(ncols):
                    val = row[ci] if ci < len(row) else ""
                    cell = tbl.Cell(ri+2, ci+1).Range
                    cell.Text = re.sub(r'\*\*(.*?)\*\*', r'\1', val).replace('`','')
            # move cursor after table
            word.Selection.EndKey(Unit=6)  # wdStory
            sel.TypeParagraph()
            continue

        # headings
        if stripped.startswith('#'):
            m = re.match(r'(#+)\s*(.*)', stripped)
            level = len(m.group(1))
            text = m.group(2).strip()
            style_map = {1:WD_H1,2:WD_H2,3:WD_H3,4:WD_H4}
            sel.Style = doc.Styles(style_map.get(level, WD_H4))
            write_inline(text)
            sel.TypeParagraph()
            sel.Style = doc.Styles(WD_NORMAL)
            i += 1
            continue

        # horizontal rule
        if stripped in ('---','***','___'):
            i += 1
            continue

        # bullet list
        if re.match(r'^[-*]\s+', stripped):
            sel.Style = doc.Styles(WD_LIST_BULLET)
            write_inline(re.sub(r'^[-*]\s+','',stripped))
            sel.TypeParagraph()
            sel.Style = doc.Styles(WD_NORMAL)
            i += 1
            continue

        # numbered list
        if re.match(r'^\d+\.\s+', stripped):
            sel.Style = doc.Styles(WD_LIST_NUMBER)
            write_inline(re.sub(r'^\d+\.\s+','',stripped))
            sel.TypeParagraph()
            sel.Style = doc.Styles(WD_NORMAL)
            i += 1
            continue

        # blank
        if stripped == '':
            i += 1
            continue

        # normal paragraph
        sel.Style = doc.Styles(WD_NORMAL)
        write_inline(stripped)
        sel.TypeParagraph()
        i += 1

    doc.SaveAs(docx_path, FileFormat=16)  # wdFormatDocumentDefault (.docx)
    doc.Close()
    word.Quit()
    print("OK:", docx_path)

if __name__ == '__main__':
    md_to_docx(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv)>3 else "")
