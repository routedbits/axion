package cli

import "strings"

// logo has a pixel per character, two rows to a line of text. The stars are the
// route with the particle, which have a color.
const logo = `
     ##       ****          ####  ##      ####      ##      ##
    ####      ******      ######  ##    ########    ###     ##
    ####          ****  ####      ##   ###    ###   ####    ##
   ######           * ** #        ##   ##      ##   #####   ##
   ##  ##            ****         ##   ##      ##   ## ###  ##
  ##    ##           ****         ##   ##      ##   ##  ### ##
 ###    ###         # ** *        ##   ##      ##   ##   #####
 ##      ##       ####  ****      ##   ###    ###   ##    ####
###      ###  ######      ******  ##    ########    ##     ###
##        ##  ####          ****  ##      ####      ##      ##`

const logoColor = "38;5;33" // blue; the rest has the color of the terminal's text

// drawLogo shows the logo, if there is room for it.
func (s *Shell) drawLogo() {
	rows := strings.Split(strings.Trim(logo, "\n"), "\n")
	columns := 0
	for _, r := range rows {
		columns = max(columns, len(r))
	}
	if s.screen == nil || s.whole { // it is for eyes, not for "| match"
		return
	}
	if w, h := size(s.screen.Terminal); w < columns+2 || h < 20 {
		return
	}
	at := func(row, column int) byte {
		if column < len(rows[row]) {
			return rows[row][column]
		}
		return ' '
	}
	var b strings.Builder
	for row := 0; row < len(rows); row += 2 {
		b.WriteString("\n ")
		for column := range max(len(rows[row]), len(rows[row+1])) {
			top, bottom := at(row, column), at(row+1, column)
			glyph := " "
			switch {
			case top != ' ' && bottom != ' ':
				glyph = "█"
			case top != ' ':
				glyph = "▀"
			case bottom != ' ':
				glyph = "▄"
			}
			if top == '*' || bottom == '*' {
				glyph = s.paint(logoColor, glyph)
			}
			b.WriteString(glyph)
		}
	}
	s.printf("%s\n\n", b.String())
}
