# Porównywarka menu kontekstowego

Uruchom `Uruchom.cmd` z folderu **Kopia**.

## Rejestracje menu

Zakładka **Rejestracje menu** pokazuje wpisy zarejestrowane w Windows. Lista powstaje po uruchomieniu programu, bez otwierania menu prawym przyciskiem. Wybierz kategorię z lewej strony, na przykład **Wszystkie pliki**, **Foldery**, **Tło folderu** albo **Dyski**. Aby przejrzeć wpisy powiązane z rozszerzeniem, wybierz **Typy plików** i rozszerzenie z listy.

Kolumna **Stan** pokazuje, czy wpis jest zarejestrowany, ukryty, wyłączony, zablokowany lub oznaczony jako dostępny po przytrzymaniu klawisza Shift. Zaznaczenie wiersza pokazuje źródło wpisu. Zawartość konkretnego menu nadal zależy od klikniętego obiektu i decyzji Eksploratora.

## Nazwy z otwartego menu PPM

1. Zostaw Porównywarkę uruchomioną i kliknij prawym przyciskiem w Eksploratorze lub na pulpicie. Puste miejsce na pulpicie i ikona Kosza mają odrębne kategorie.
2. W zakładce **Menu PPM** pojawią się pozycje udostępnione przez otwarte menu oraz jego obraz, jeśli uda się go przechwycić. Z rozwijanej listy możesz wrócić do ostatniego odczytu danej kategorii, np. **Kosz systemowy**, **Pulpit**, **Dysk**, **Ten komputer** lub **Biblioteki**. Wybierz **Ostatnie menu**, aby zawsze widzieć najnowszy odczyt.

Obraz pokazuje także ikony i pozycje, których nazwy mogą być niedostępne do odczytu. Jeśli odczyt się nie uda, Porównywarka informuje o tym w zakładce **Menu PPM**. Gdy nie uda się rozpoznać klikniętego obiektu, odczyt z menu pojawia się w kategorii **Inne menu**.

## Katalog obserwacji

Nazwy odczytane z otwartego menu są dopisywane automatycznie. Zakładka **Katalog obserwacji** grupuje je m.in. według typów plików, folderów, tła folderu, pulpitu, Kosza i dysków. Wybierz **Wszystkie kategorie**, aby zobaczyć również akcje z menu, którego kontekstu program nie rozpoznał.

Wpis pozostaje w katalogu, nawet jeśli kolejne otwarte menu go nie zawiera. Widok katalogu pokazuje każdą nazwę raz, a kolumna **Maks. w jednym menu** podaje największą odczytaną liczbę jej wystąpień. Zaznacz **Pokaż ostatni odczyt w kolejności menu**, aby zobaczyć pełną ostatnio odczytaną listę z danej kategorii, łącznie z powtórzeniami. Nad listą pojawia się też nazwa klikniętego obiektu lub otwartego folderu, jeśli program ją rozpoznał.

Program wczytuje katalog z pliku `obserwacje.json` w folderze głównym. Zachowuje dotychczasowe akcje i po aktualizacji dopisuje listę ostatniego odczytu każdej kategorii.

## Rejestr i monitorowanie

W zakładce **Rejestr i monitorowanie** program pokazuje aktualne rejestracje i odczytuje je ponownie 25 sekund po każdym skanie. Gdy wykryje zmianę, zapisuje ją w zakładce **Zmiany** i powiadamia przy pasku zadań. Kliknięcie powiadomienia albo przycisku **Ostatnie zmiany** otwiera tę zakładkę.

W zakładce **Zmiany** można wybrać wcześniejszy odczyt według daty i zakresu, a po zaznaczeniu wpisu zobaczyć jego stan przed i po zmianie. Dziennik `zmiany.jsonl` w folderze głównym jest wczytywany przy kolejnym uruchomieniu.

Wpisz np. `mp3` i wybierz **Odśwież teraz**, jeśli chcesz uwzględnić skojarzenia danego typu pliku. Zmiana rozszerzenia rozpoczyna porównanie od nowego stanu. Puste pole wybiera wpisy ogólne. Minimalizacja okna pozwala monitorować dalej. Zamknięcie okna kończy monitorowanie.

Przycisk **Porównaj z teraz** domyślnie porównuje aktualny odczyt z pierwszym odczytem w tej sesji dla danego zakresu. **Wybierz zapis bazowy** pozwala wskazać wcześniejszy plik JSON jako bazę. **Zapisz stan** zapisuje aktualny odczyt bez zastępowania wybranej bazy. Przycisk **Porównaj dwa pliki** porównuje wskazany starszy i nowszy zapis. Nad wynikiem widać oba porównane stany, a w kolumnie **Zmiana** widać rodzaj różnicy.

Wpisy w zakładce **Rejestr i monitorowanie** to dane techniczne. Eksplorator może wyświetlać je pod innymi nazwami i dobierać pozycje dynamicznie zależnie od klikniętego pliku. Niedostępne manifesty MSIX pojawiają się w **Uwagach skanowania**.

