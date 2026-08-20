package main

import (
	"fmt"

	yaml "gopkg.in/yaml.v2"
)

type Cart struct {
	ID       string `json:"id"`
	Customer string `json:"customer"`
	Tier     string `json:"tier"`
	Lines    []Line `json:"lines"`
}

type Line struct {
	SKU      string `json:"sku"`
	Qty      int    `json:"qty"`
	UnitCent int64  `json:"unitCent"`
}

type Rules struct {
	Version   string           `yaml:"version"`
	Currency  string           `yaml:"currency"`
	Tiers     map[string]Tier  `yaml:"tiers"`
	Overrides map[string]int64 `yaml:"overrides"`
	Shipping  Shipping         `yaml:"shipping"`
}

type Tier struct {
	DiscountPct int   `yaml:"discount_pct"`
	MinSpend    int64 `yaml:"min_spend_cent"`
	FreeShip    bool  `yaml:"free_shipping"`
}

type Shipping struct {
	FlatCent      int64 `yaml:"flat_cent"`
	FreeAboveCent int64 `yaml:"free_above_cent"`
}

type Pricer struct {
	raw []byte
}

func NewPricer(rulesYAML []byte) *Pricer { return &Pricer{raw: rulesYAML} }

func (p *Pricer) Price(c Cart) (Receipt, error) {
	var rules Rules
	if err := yaml.Unmarshal(p.raw, &rules); err != nil {
		return Receipt{}, fmt.Errorf("parse pricing rules: %w", err)
	}

	var subtotal int64
	for _, l := range c.Lines {
		unit := l.UnitCent
		if override, ok := rules.Overrides[l.SKU]; ok {
			unit = override
		}
		subtotal += int64(l.Qty) * unit
	}

	tier := rules.Tiers[c.Tier]
	var discount int64
	if subtotal >= tier.MinSpend {
		discount = subtotal * int64(tier.DiscountPct) / 100
	}

	shipping := rules.Shipping.FlatCent
	if tier.FreeShip || subtotal-discount >= rules.Shipping.FreeAboveCent {
		shipping = 0
	}

	return Receipt{
		CartID:      c.ID,
		Currency:    rules.Currency,
		RulesVer:    rules.Version,
		SubtotalCnt: subtotal,
		DiscountCnt: discount,
		ShippingCnt: shipping,
		TotalCent:   subtotal - discount + shipping,
	}, nil
}

type Receipt struct {
	CartID      string `json:"cartId"`
	Currency    string `json:"currency"`
	RulesVer    string `json:"rulesVersion"`
	SubtotalCnt int64  `json:"subtotalCent"`
	DiscountCnt int64  `json:"discountCent"`
	ShippingCnt int64  `json:"shippingCent"`
	TotalCent   int64  `json:"totalCent"`
}

const pricingRules = `
version: "2026.08.1"
currency: EUR
tiers:
  standard: {discount_pct: 0,  min_spend_cent: 0,     free_shipping: false}
  gold:     {discount_pct: 10, min_spend_cent: 5000,  free_shipping: false}
  staff:    {discount_pct: 30, min_spend_cent: 0,     free_shipping: true}
overrides:
  SKU-3390: 7999
  SKU-7781: 999
shipping:
  flat_cent: 499
  free_above_cent: 10000
`
