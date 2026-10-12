import { expect, test } from '@jest/globals';
import { searchAvailableMessages } from './availableHistorySearch';
import type { TimelineMessage } from './conversationContract';
test('searches only supplied projection and keeps duplicate text as distinct identities', () => {
  const messages:TimelineMessage[] = [
    {id:'a',own:false,time:'12:00',text:'Привет\nשלום 🙂 https://example.org/a'},
    {id:'b',own:true,time:'12:01',text:'Привет\nשלום 🙂 https://example.org/a'},
    {id:'c',own:true,time:'12:02',text:'Привет',deleted:true},
  ];
  expect(searchAvailableMessages(messages,' ПРИВЕТ ').map(message => message.id)).toEqual(['a','b']);
  expect(searchAvailableMessages(messages,'שלום 🙂')).toEqual(messages.slice(0,2));
  expect(searchAvailableMessages(messages.slice(1),'example.org')).toEqual([messages[1]]);
  expect(searchAvailableMessages(messages,'')).toEqual([]);
  expect(searchAvailableMessages(messages,'missing')).toEqual([]);
});
test('does not interpret query as regex or alter long messages', () => {
  const message = {id:'long',own:true,time:'12:00',text:`${'я'.repeat(20000)} [a.*]`};
  expect(searchAvailableMessages([message],'a.*')).toEqual([message]);
  expect(searchAvailableMessages([message],'a.+')).toEqual([]);
  expect(message.text.length).toBe(20006);
});
