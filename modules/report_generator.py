

from html import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle
)
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether
)


# -----------------------------------------
# AURELIA DESIGN SYSTEM
# -----------------------------------------

NAVY = colors.HexColor("#182437")
DARK_NAVY = colors.HexColor("#101827")
GOLD = colors.HexColor("#C5A46D")
IVORY = colors.HexColor("#F3F0E8")
MUTED = colors.HexColor("#697586")
BORDER = colors.HexColor("#DED9CE")
WHITE = colors.white

RISK_COLORS = {
    "HIGH": colors.HexColor("#C85D5D"),
    "MEDIUM": colors.HexColor("#C18C32"),
    "LOW": colors.HexColor("#43876C")
}


def generate_report(report, output_path):
    """
    Generate a professionally formatted AURELIA
    cybersecurity investigation report.
    """

    page_width, page_height = A4

    document = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=19 * mm,
        bottomMargin=22 * mm,
        title="AURELIA Investigation Report",
        author="AURELIA Cybersecurity Intelligence Suite"
    )

    available_width = page_width - 40 * mm

    styles = getSampleStyleSheet()

    # -----------------------------------------
    # TYPOGRAPHY
    # -----------------------------------------

    brand_style = ParagraphStyle(
        "Brand",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=25,
        leading=29,
        textColor=NAVY,
        alignment=0,
        spaceAfter=2
    )

    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=MUTED,
        tracking=1
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=14,
        textColor=NAVY,
        spaceBefore=13,
        spaceAfter=8
    )

    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12,
        textColor=NAVY
    )

    label_style = ParagraphStyle(
        "Label",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        leading=10,
        textColor=MUTED
    )

    value_style = ParagraphStyle(
        "Value",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=NAVY
    )

    table_header_style = ParagraphStyle(
        "TableHeader",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        leading=10,
        textColor=WHITE
    )

    story = []

    # -----------------------------------------
    # HEADER
    # -----------------------------------------

    brand_block = [
        Paragraph("AURELIA", brand_style),
        Paragraph(
            "CYBERSECURITY INTELLIGENCE SUITE",
            subtitle_style
        )
    ]

    header_data = [[
        brand_block,
        Paragraph(
            "<b>INVESTIGATION</b><br/>"
            "<font color='#697586' size='8'>"
            "ANALYSIS REPORT</font>",
            ParagraphStyle(
                "HeaderRight",
                parent=styles["Normal"],
                fontName="Helvetica",
                fontSize=10,
                leading=15,
                alignment=2,
                textColor=NAVY
            )
        )
    ]]

    header_table = Table(
        header_data,
        colWidths=[
            available_width * 0.68,
            available_width * 0.32
        ]
    )

    header_table.setStyle(
        TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN", (1, 0), (1, 0), "RIGHT"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10)
        ])
    )

    story.append(header_table)

    story.append(
        HRFlowable(
            width="100%",
            thickness=2,
            color=GOLD,
            spaceAfter=16
        )
    )

    # -----------------------------------------
    # REPORT INFORMATION
    # -----------------------------------------

    timestamp = report.get("timestamp")

    if timestamp:
        formatted_time = timestamp.strftime(
            "%d %B %Y | %I:%M:%S %p"
        )
    else:
        formatted_time = "Unavailable"

    report_id = escape(
        str(report.get("report_id", "N/A"))
    )

    risk = str(report.get("risk", "Unknown")).upper()
    risk_color = RISK_COLORS.get(risk, MUTED)

    story.append(
        Paragraph("INVESTIGATION OVERVIEW", heading_style)
    )

    summary_data = [
        [
            Paragraph("REPORT IDENTIFIER", label_style),
            Paragraph("ANALYSIS DATE", label_style)
        ],
        [
            Paragraph(report_id, value_style),
            Paragraph(escape(formatted_time), value_style)
        ],
        [
            Paragraph("RISK CLASSIFICATION", label_style),
            Paragraph("DETECTED INDICATORS", label_style)
        ],
        [
            Paragraph(
                f"<font color='{risk_color.hexval()}'>"
                f"<b>{escape(risk)}</b></font>",
                value_style
            ),
            Paragraph(
                str(report.get("total_indicators", 0)),
                value_style
            )
        ]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[
            available_width * 0.5,
            available_width * 0.5
        ]
    )

    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), IVORY),
            ("BOX", (0, 0), (-1, -1), 0.7, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9)
        ])
    )

    story.append(summary_table)

    # -----------------------------------------
    # DETECTED INDICATORS
    # -----------------------------------------

    story.append(
        Paragraph("DETECTED INDICATORS", heading_style)
    )

    story.append(
        Paragraph(
            "The following indicators were identified "
            "by the AURELIA analysis engine.",
            body_style
        )
    )

    story.append(Spacer(1, 9))

    indicator_data = [[
        Paragraph("CATEGORY", table_header_style),
        Paragraph("SEVERITY", table_header_style),
        Paragraph("DESCRIPTION", table_header_style)
    ]]

    for item in report.get("indicators", []):

        category = escape(str(item.get("category", "Unknown")))
        severity = escape(str(item.get("severity", "Unknown")))
        description = escape(str(item.get("indicator", "")))

        indicator_data.append([
            Paragraph(category, body_style),
            Paragraph(f"<b>{severity.upper()}</b>", body_style),
            Paragraph(description, body_style)
        ])

    if len(indicator_data) == 1:
        indicator_data.append([
            Paragraph("None detected", body_style),
            Paragraph("-", body_style),
            Paragraph(
                "No indicators matched the current detection rules.",
                body_style
            )
        ])

    indicator_table = Table(
        indicator_data,
        colWidths=[
            available_width * 0.23,
            available_width * 0.18,
            available_width * 0.59
        ],
        repeatRows=1,
        hAlign="LEFT"
    )

    indicator_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                WHITE,
                IVORY
            ]),
            ("GRID", (0, 0), (-1, -1), 0.45, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9)
        ])
    )

    story.append(indicator_table)

    # -----------------------------------------
    # SECURITY DISCLAIMER
    # -----------------------------------------

    disclaimer = [
        Paragraph("SECURITY DISCLAIMER", heading_style),
        Paragraph(
            "This document contains the output of AURELIA's "
            "rule-based educational email analysis engine. "
            "Detected indicators are preliminary signals and "
            "do not establish whether an email is malicious or "
            "safe. Legitimate emails may contain these indicators, "
            "and suspicious emails may not trigger the current rules. "
            "Independent verification is recommended.",
            body_style
        )
    ]

    story.append(Spacer(1, 12))
    story.append(KeepTogether(disclaimer))

    # -----------------------------------------
    # FOOTER
    # -----------------------------------------

    def add_page_footer(canvas, doc):

        canvas.saveState()

        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.6)

        canvas.line(
            20 * mm,
            16 * mm,
            page_width - 20 * mm,
            16 * mm
        )

        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)

        canvas.drawString(
            20 * mm,
            10 * mm,
            "AURELIA | CONFIDENTIAL INVESTIGATION DOCUMENT"
        )

        canvas.drawRightString(
            page_width - 20 * mm,
            10 * mm,
            f"PAGE {doc.page}"
        )

        canvas.restoreState()

    # -----------------------------------------
    # BUILD PDF
    # -----------------------------------------

    document.build(
        story,
        onFirstPage=add_page_footer,
        onLaterPages=add_page_footer
    )
