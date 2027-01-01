import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const MOLNAR = '10.1145/1030083.1030112';
const CHIEN = '10.1109/TDSC.2007.70226';
const STW = '10.1109/TDSC.2009.26';
const DARCO = '10.1109/TDSC.2010.75';
const PHAN = '10.1109/TDSC.2008.33';
const TSUDIK = '10.1007/978-3-540-75551-7_4';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [MOLNAR]: 'Molnar and Wagner (ACM CCS 2004)',
  [CHIEN]: 'Chien (IEEE TDSC 2007)',
  [STW]: 'Sun, Ting and Wang (IEEE TDSC 2011)',
  [DARCO]: 'D’Arco and De Santis (IEEE TDSC 2011)',
  [PHAN]: 'Phan (IEEE TDSC 2009)',
  [TSUDIK]: 'Tsudik (PET 2007)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-ops': [
    { paper: MOLNAR, why: 'Why tags are so constrained: the estimates of a few thousand gates in a whole tag, the expectation that little beyond XOR and comparisons fits, and why item-level library tagging makes tracking a patron a real harm.' },
    { paper: CHIEN, why: 'Chien’s gate budget for security on a low-cost tag and his four classes of RFID protocol, ending in the ultralightweight class that uses only bitwise operations and addition.' },
  ],
  'panel-honest': [
    { paper: CHIEN, why: 'Fig. 1 is the protocol run here: the A, B, C and D equations, the tag’s two entries, the reader probing a second time for the old IDS, and the update of IDS, K1 and K2 after both checks pass.' },
  ],
  'panel-attack1': [
    { paper: STW, why: 'Section 3: record A‖B‖C, block D, let one honest session run on the old IDS, then replay to the tag’s old entry. Section 2 states the two facts the attack needs: the rotation by Hamming weight, and a database that discards old values.' },
  ],
  'panel-attack2': [
    { paper: STW, why: 'Section 4: flip bit k of A and the most significant bit of C; for one k the tag accepts, within 96 tries, and then rejects the genuine reader because its next K2 differs.' },
    { paper: DARCO, why: 'The same weakness pushed further: an accepted flip reveals the rotation amount, adding 2^95 to C covers both signs at once, and the replies to many such flips disclose the identity and then every secret of the tag.' },
  ],
  'panel-two': [
    { paper: STW, why: 'Section 5: keeping two copies in the database stops the first attack, because the old IDS can still be found, but not the second, because the tag’s next IDS matches while its K2 does not.' },
  ],
  'panel-trace': [
    { paper: PHAN, why: 'Section 4: in the Juels–Weis untraceability game a passive eavesdropper guesses the last bit of the static ID as the XOR of the last bits of C and D, and is right with probability three in four.' },
    { paper: MOLNAR, why: 'What tracking means for a library: a static identifier lets anyone with a reader follow a book and the person carrying it, or recognise a book on a list.' },
  ],
  'panel-dunces': [
    { paper: TSUDIK, why: 'Fig. 2 is YA-TRAP as run here: a reader timestamp, a keyed hash of it if it is newer than the one stored, a random reply if not, and a second keyed hash over two nonces. Section 2.3 names the future-timestamp denial of service, and section 2.4 the slower fall-back that still identifies the tag.' },
  ],
  challenge: [
    { paper: STW, why: 'The attack the worked program runs: one overheard session, then at most 96 sends that each flip one bit of A and the top bit of C, until the tag accepts and the reader is locked out.' },
    { paper: CHIEN, why: 'The protocol the game runs, with every check it specifies, so that being accepted by the tag is a real event and not a simulated one.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-ops': 'Cheap tags',
  'panel-honest': 'SASI, run honestly',
  'panel-attack1': 'Attack 1: replay',
  'panel-attack2': 'Attack 2: flip two bits',
  'panel-two': 'Two database entries',
  'panel-trace': 'Tracing a tag',
  'panel-dunces': 'A contrast: the Dunces',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
