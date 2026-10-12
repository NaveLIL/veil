import React from 'react';
import { afterEach, expect, jest, test } from '@jest/globals';
import { cleanup, fireEvent, render } from '@testing-library/react-native';
import { MessageBody } from './MessageBody';
import { MessageRow } from './MessageRow';
import { MessageActionsPanel } from './MessageActionsPanel';
import { palettes } from './appearance';
import { directTextCapabilities, type TimelineConversation } from './conversationContract';
afterEach(cleanup);
const message = {id:'link', own:false, text:'Ссылка https://example.org/a.', time:'12:00'};
const props = {message, c:palettes.OLED, style:{}};
test('render is passive; explicit tap and long press issue different commands', () => {
  const onOpenLink = jest.fn(), onMessage = jest.fn(), stopPropagation = jest.fn();
  const ui = render(<MessageBody {...props} onOpenLink={onOpenLink} onMessage={onMessage} />);
  expect(onOpenLink).not.toHaveBeenCalled();
  fireEvent(ui.getByTestId('web-link-link-0'), 'press', {stopPropagation});
  expect(onOpenLink).toHaveBeenCalledWith(message, 'https://example.org/a');
  expect(onMessage).not.toHaveBeenCalled();
  fireEvent(ui.getByTestId('web-link-link-0'), 'longPress', {stopPropagation});
  expect(onMessage).toHaveBeenCalledWith(message);
  expect(onOpenLink).toHaveBeenCalledTimes(1);
  expect(stopPropagation).toHaveBeenCalledTimes(2);
});
test('deleted messages and hosts without a command cannot open a link', () => {
  const onOpenLink = jest.fn();
  const ui = render(<MessageBody {...props} message={{...message, deleted:true}} onOpenLink={onOpenLink} />);
  expect(ui.queryByTestId('web-link-link-0')).toBeNull();
  ui.rerender(<MessageBody {...props} />);
  expect(ui.queryByTestId('web-link-link-0')).toBeNull();
});
test('grouped accessibility node exposes explicit link and long-press actions', () => {
  const onOpenLink = jest.fn(), onMessage = jest.fn();
  const chat: TimelineConversation = {id:'chat', name:'Друг', username:'peer', initials:'Д', color:'#fff', unread:0, kind:'direct', messages:[message]};
  const ui = render(<MessageRow item={message} chat={chat} c={palettes.OLED} grouped onRetry={() => {}}
    onMessage={onMessage} onOpenLink={onOpenLink} />);
  const target = ui.getByLabelText(/^Друг: Ссылка/);
  expect(target.props.accessibilityActions.map((item:{name:string}) => item.name)).toEqual(['longpress','open-link-0']);
  fireEvent(target, 'accessibilityAction', {nativeEvent:{actionName:'open-link-0'}});
  expect(onOpenLink).toHaveBeenCalledWith(message, 'https://example.org/a');
});
test('native actions provide a full touch target without enabling unsupported reply/edit/delete', () => {
  const onClose = jest.fn(), onOpenLink = jest.fn();
  const ui = render(<MessageActionsPanel {...props} reduceMotion capabilities={directTextCapabilities}
    onClose={onClose} onAction={jest.fn()} onOpenLink={onOpenLink} />);
  expect(ui.queryByRole('button',{name:'Ответить'})).toBeNull();
  fireEvent.press(ui.getByRole('button', {name:'Открыть ссылку 1: https://example.org/a'}));
  expect(onClose).toHaveBeenCalledTimes(1);
  expect(onOpenLink).toHaveBeenCalledWith(message, 'https://example.org/a');
});
