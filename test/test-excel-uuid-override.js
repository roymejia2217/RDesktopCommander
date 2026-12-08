import assert from 'node:assert/strict';
import ExcelJS from 'exceljs';

const workbook = new ExcelJS.Workbook();
const worksheet = workbook.addWorksheet('Audit');
worksheet.getCell('A1').value = 10;
worksheet.getCell('A2').value = 20;

worksheet.addConditionalFormatting({
  ref: 'A1:A2',
  rules: [
    {
      type: 'dataBar',
      gradient: false,
      cfvo: [
        { type: 'min' },
        { type: 'max' },
      ],
      color: { argb: 'FF638EC6' },
    },
  ],
});

const buffer = await workbook.xlsx.writeBuffer();
assert.ok(buffer.byteLength > 0, 'ExcelJS should serialize a workbook using extended data bars');

// Exercise the upgraded official Archiver and Unzipper through ExcelJS's
// real XLSX write/read APIs, not just package version declarations.
const restored = new ExcelJS.Workbook();
await restored.xlsx.load(buffer);
assert.equal(restored.getWorksheet('Audit')?.getCell('A1').value, 10);
assert.equal(restored.getWorksheet('Audit')?.getCell('A2').value, 20);

// ExcelJS's streaming writer uses Archiver's callable CommonJS interface,
// unlike writeBuffer(); incompatible transitive major overrides break it.
const streamed = new ExcelJS.stream.xlsx.WorkbookWriter({ useSharedStrings: true });
streamed.addWorksheet('Stream').addRow(['stream', 42]).commit();
await streamed.commit();
const streamedReader = new ExcelJS.Workbook();
await streamedReader.xlsx.load(streamed.stream.toBuffer());
assert.equal(streamedReader.getWorksheet('Stream')?.getCell('B1').value, 42);

const rule = worksheet.conditionalFormattings[0]?.rules[0];
assert.equal(rule?.type, 'dataBar');
assert.match(
  String(rule?.x14Id ?? ''),
  /^\{[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}$/,
  'ExcelJS should generate an RFC-compatible v4 UUID for the extended rule',
);

console.log('ExcelJS uuid override compatibility test passed');
