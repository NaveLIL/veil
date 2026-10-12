import React from 'react';
import { Modal } from 'react-native';
import { afterEach, expect, jest, test } from '@jest/globals';
import { cleanup, fireEvent, render } from '@testing-library/react-native';
import { HistorySearchPanel } from './HistorySearchPanel';
import { palettes } from './appearance';
import { LanguageProvider } from './localization';
import { LanguagePicker } from './LanguagePicker';
afterEach(cleanup);
const result={id:'result',own:false,text:'Найденный текст',time:'12:00'};
const props={c:palettes.OLED,reduceMotion:true,query:'текст',results:[result],available:true,onQuery:jest.fn(),onSelect:jest.fn(),onClose:jest.fn()};
test('result selection uses ordinary sheet dismiss; system Back only closes the search',()=>{
  const onSelect=jest.fn(),onClose=jest.fn();
  const ui=render(<HistorySearchPanel {...props} onSelect={onSelect} onClose={onClose} />);
  fireEvent.press(ui.getByRole('button',{name:/Показать сообщение:/}));
  expect(onSelect).toHaveBeenCalledWith('result');expect(onClose).not.toHaveBeenCalled();
  ui.unmount();
  const other=render(<HistorySearchPanel {...props} onSelect={onSelect} onClose={onClose} />);
  fireEvent(other.UNSAFE_getByType(Modal),'requestClose');
  expect(onClose).toHaveBeenCalledTimes(1);expect(onSelect).toHaveBeenCalledTimes(1);
});
test('query, no matches and unavailable projection use truthful shared presentation',()=>{
  const onQuery=jest.fn();
  const ui=render(<HistorySearchPanel {...props} onQuery={onQuery} results={[]} />);
  fireEvent.changeText(ui.getByTestId('history-search-input'),'שלום');expect(onQuery).toHaveBeenCalledWith('שלום');
  expect(ui.getByText('Совпадений в доступной истории нет')).toBeTruthy();
  ui.rerender(<HistorySearchPanel {...props} available={false} />);
  expect(ui.getByText('История сейчас недоступна')).toBeTruthy();expect(ui.queryByText('Найденный текст')).toBeNull();
  expect(ui.getByText(/Поиск не загружает более раннюю историю/)).toBeTruthy();
});
test('English history search localizes author context while preserving message and author data', () => {
  const text = 'Привет / שלום / https://example.invalid/';
  const onSelect = jest.fn();
  const ui = render(<LanguageProvider>
    <LanguagePicker c={palettes.OLED} />
    <HistorySearchPanel {...props} onSelect={onSelect} results={[
      { ...result, id: 'own-id', own: true, text },
      { ...result, id: 'unknown-id', text },
      { ...result, id: 'named-id', author: 'Алиса', text },
    ]} />
  </LanguageProvider>);
  fireEvent.press(ui.getByRole('radio', { name: 'English' }));
  expect(ui.getByText('You · 12:00')).toBeTruthy();
  expect(ui.getByText('Conversation partner · 12:00')).toBeTruthy();
  expect(ui.getByText('Алиса · 12:00')).toBeTruthy();
  expect(ui.getAllByText(text)).toHaveLength(3);
  expect(ui.queryByText('Вы · 12:00')).toBeNull();
  const own = ui.getByRole('button', { name: `Show message: You. ${text}. 12:00` });
  expect(ui.getByRole('button', { name: `Show message: Conversation partner. ${text}. 12:00` })).toBeTruthy();
  fireEvent.press(own);
  expect(onSelect).toHaveBeenCalledWith('own-id');
});
