package main

import (
	"fmt"

	"golang.org/x/text/language"
)

type Order struct {
	ID     string `json:"id"`
	Locale string `json:"-"`
	Items  []Item `json:"items"`
}

type Item struct {
	SKU      string `json:"sku"`
	Qty      int    `json:"qty"`
	UnitCent int64  `json:"unitCent"`
}

type Receipt struct {
	OrderID   string `json:"orderId"`
	Language  string `json:"language"`
	TotalCent int64  `json:"totalCent"`
	Summary   string `json:"summary"`
}

type Storefront struct {
	matcher   language.Matcher
	supported []string
}

func NewStorefront() *Storefront {
	return &Storefront{
		matcher: language.NewMatcher([]language.Tag{
			language.AmericanEnglish,
			language.German,
			language.French,
			language.BrazilianPortuguese,
			language.Japanese,
		}),
		supported: []string{"en-US", "de-DE", "fr-FR", "pt-BR", "ja-JP"},
	}
}

func (s *Storefront) Checkout(o Order) Receipt {
	tag, index := language.MatchStrings(s.matcher, o.Locale)

	var total int64
	for _, it := range o.Items {
		total += int64(it.Qty) * it.UnitCent
	}

	lang := "en-US"
	if index >= 0 && index < len(s.supported) {
		lang = s.supported[index]
	}

	return Receipt{
		OrderID:   o.ID,
		Language:  lang,
		TotalCent: total,
		Summary:   fmt.Sprintf("%s: %d items, %s", o.ID, len(o.Items), tag),
	}
}
