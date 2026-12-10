'use strict';

const defaultFractionDigits = {};
for (let first = 65; first <= 90; ++first) {
  for (let second = 65; second <= 90; ++second) {
    for (let third = 65; third <= 90; ++third) {
      const currency = String.fromCharCode(first, second, third);
      const options = new Intl.NumberFormat('en', { style: 'currency', currency })
        .resolvedOptions();
      const { minimumFractionDigits, maximumFractionDigits } = options;
      if (minimumFractionDigits !== 2 || maximumFractionDigits !== 2) {
        defaultFractionDigits[currency] = [minimumFractionDigits, maximumFractionDigits];
      }
    }
  }
}

const currencyCases = ['jpy', 'USD', 'CHF', 'bhd', 'CLF', 'RSD', 'XXX', 'ZZZ'].flatMap(
  currency => [{}, { currencySign: 'accounting' },
    { notation: 'scientific' }, { minimumFractionDigits: 1 }, { maximumFractionDigits: 3 }]
    .map(options => {
      const formatter = new Intl.NumberFormat('en', { style: 'currency', currency, ...options });
      return [currency, options, formatter.resolvedOptions(),
        formatter.formatToParts(-1.125), formatter.formatRangeToParts(1.125, 1.129)];
    }));

console.log(JSON.stringify({ defaultFractionDigits, currencyCases }));
