module Attacks where

import Data.Char (toUpper)
import Data.List (isPrefixOf, stripPrefix)

import Model
import Flight

-- Общие состояния системы БАС и функция-триггер отказа

-- штатное состояние: все функции БАС работают нормально, атака полностью отражена
normalState :: SystemState
normalState =
    SystemState True True True True True

-- частичная компрометация: полет продолжается, но защита пробита или произошла утечка данных
compromisedState :: SystemState
compromisedState =
    SystemState True True True True False

-- срыв целевой миссии при сохранении базового управления аппаратом (например, вынужденный возврат)
degradedMissionState :: SystemState
degradedMissionState =
    SystemState False True True True False

-- отказ канала телеметрии или видеопотока («ослепление» оператора)
telemetryFailureState :: SystemState
telemetryFailureState =
    SystemState False True False True False

-- отказ или захват навигационной подсистемы (спуфинг GNSS или подмена маршрута)
navigationFailureState :: SystemState
navigationFailureState =
    SystemState False False True False False

-- полная потеря управления, связи и миссии (критический отказ БАС)
lostControlState :: SystemState
lostControlState =
    SystemState False False False False False

-- параметризованный триггер отказа: возвращает True (отказ), если нарушен хотя бы один параметр безопасности
securityFailure :: FailureTrigger
securityFailure state =
    not (missionAvailable state)
    || not (controlAvailable state)
    || not (telemetryAvailable state)
    || not (navigationAvailable state)
    || not (attackRepelled state)

-- функция создания успешного конечного состояния (ущерб равен Nothing, состояние штатное)
successfulOutcome :: String -> [Consequence] -> Outcome
successfulOutcome name consequences =
    Outcome name normalState consequences Nothing

-- функция создания неуспешного конечного состояния — отказа (содержит оценку ущерба Just d)
failedOutcome
    :: String
    -> SystemState
    -> [Consequence]
    -> Damage
    -> Outcome
failedOutcome name state consequences d =
    Outcome name state consequences (Just d)

-- функция определения категории тяжести системного последствия по средней величине ущерба U
-- пороги 3.8 / 3.0 / 1.8 являются принятой в программной модели параметризацией категорий тяжести
severityFromDamage :: Damage -> Severity
severityFromDamage d
    | u >= 3.8  = Catastrophic
    | u >= 3.0  = Hazardous
    | u >= 1.8  = Major
    | otherwise = Minor
  where
    u = damageValue d

-- функция понижения категории тяжести на одну ступень (для локальных последствий и 3-го барьера защиты)
lowerSeverity :: Severity -> Severity
lowerSeverity Catastrophic = Hazardous
lowerSeverity Hazardous    = Major
lowerSeverity Major        = Minor
lowerSeverity Minor        = Minor

-- функция снижения компонентов ущерба на 1 балл при успешном срабатывании 3-го барьера (ограничения последствий)
reduceDamage :: Damage -> Damage
reduceDamage (Damage fin rep op leg inf) =
    Damage
        (max 1 (fin - 1))
        (max 1 (rep - 1))
        (max 1 (op - 1))
        (max 1 (leg - 1))
        (max 1 (inf - 1))

-- Универсальный конструктор сценариев главы 2 (схема A -> B -> C):
-- сохраняет исходные защитные события A, B, C из методички,
-- а после наступления отказа (исходы k3 и k4) добавляет сценарии
-- парирования отказа (2-й барьер) и ограничения последствий (3-й барьер)

legacyAttack
    :: String
    -> ThreatRank
    -> (Mitigation, Double, String)     -- параметры парирования: (тип метода, вероятность pMitigate, описание)
    -> (Double, String, SystemState)    -- Вероятность, действие и состояние при успешном ограничении последствий.
    -> (SystemState, SystemState)
    -> (Double, String)
    -> (Double, String)
    -> (Double, String)
    -> (String, String, String, String)
    -> Damage
    -> Damage
    -> Attack
legacyAttack name rank
             (mitigationAction, pMitigate, mitigationDesc)
             (pLimit, limitDesc, limitedState)
             (state3, state4)
             (pA, a) (pB, b) (pC, c)
             (k1, k2, k3, k4) d3 d4 =
    Attack name rank securityFailure tree
  where
    tree =
        Event a Nothing Primary
            [ Branch "Да" pA Nothing
                (End
                    (successfulOutcome
                        k1
                        [Consequence
                            ("Штатная отработка защиты: " ++ k1)
                            Local
                            Minor]))

            , Branch "Нет" (1 - pA) Nothing
                (Event b Nothing Secondary
                    [ Branch "Да" pB Nothing
                        (End
                            (successfulOutcome
                                k2
                                [Consequence
                                    ("Штатная отработка защиты: " ++ k2)
                                    Local
                                    Minor]))

                    , Branch "Нет" (1 - pB) Nothing
                        (Event c Nothing Residual
                            [ Branch "Да" pC Nothing
                                (postFailureBranch k3 d3 state3)

                            , Branch "Нет" (1 - pC) Nothing
                                (postFailureBranch k4 d4 state4)
                            ])
                    ])
            ]

    -- Исходный отказ из методички становится точкой входа в парирование.
    -- Его состояние сохраняется до срабатывания одного из защитных действий.
    postFailureBranch outcomeText baseDamage failureState =
        let sysSevFull =
                severityFromDamage baseDamage

            localSevFull =
                lowerSeverity sysSevFull

            sysSevReduced =
                lowerSeverity sysSevFull

            localSevReduced =
                lowerSeverity localSevFull

            reducedDamage =
                reduceDamage baseDamage

        in Event
            ("Отказ компонента. " ++ outcomeText ++ ". Действие парирования. " ++ mitigationDesc)
            (Just failureState) Recovered
            [ Branch "Да" pMitigate (Just mitigationAction)
                (End
                    (successfulOutcome
                        ("Отказ парирован: " ++ mitigationDesc)
                        [ Consequence
                            ("Локальная перестройка компонента (" ++ mitigationLabel mitigationAction ++ ")")
                            Local
                            Minor
                        , Consequence
                            ("Функционирование БАС сохранено после отказа: " ++ mitigationDesc)
                            Systemic
                            Minor
                        ]))

            -- Третий барьер включается только после неудачи парирования.
            , Branch "Нет" (1 - pMitigate) Nothing
                (Event
                    ("Состояние после попытки ограничить последствия. " ++ limitDesc)
                    (Just failureState) Contained
                    -- При срабатывании барьера исход остаётся отказом,
                    -- но состояние и ущерб отражают ограничение последствий.
                    [ Branch "Да" pLimit (Just LimitConsequences)
                        (End
                            (failedOutcome
                                (outcomeText ++ " (последствия ограничены: " ++ limitDesc ++ ")")
                                limitedState
                                [ Consequence
                                    ("Локальный отказ компонента (ограничен): " ++ outcomeText)
                                    Local
                                    localSevReduced
                                , Consequence
                                    ("Тяжесть снижена третьим барьером: " ++ limitDesc)
                                    Systemic
                                    sysSevReduced
                                ]
                                reducedDamage))

                    , Branch "Нет" (1 - pLimit) Nothing
                        (End
                            (failedOutcome
                                outcomeText
                                failureState
                                [ Consequence
                                    ("Локальный отказ компонента: " ++ outcomeText)
                                    Local
                                    localSevFull
                                , Consequence
                                    ("Системное последствие для БАС: " ++ outcomeText)
                                    Systemic
                                    sysSevFull
                                ]
                                baseDamage))
                    ])
            ]

-- 1. Детализированное дерево атаки на USB-порт НСУ
-- (построено по уточнениям из письма «Атаки и их последствия»)

-- Атака №1: физический доступ нарушителя к открытому USB-порту наземной станции управления
usbAttack :: Attack
usbAttack =
    Attack
        "Физический доступ нарушителя к открытому USB-порту НСУ"
        Low
        securityFailure
        usbTree

-- дерево событий для атаки на USB-порт НСУ
usbTree :: EventTree
usbTree =
    Event "Проверка аппаратной блокировки USB-порта" Nothing UsbBlocked
        [ Branch "Аппаратная блокировка сработала" 0.5 Nothing blockedPort
        , Branch "Порт остался доступен" 0.5 Nothing monitoring
        ]
  where
    blockedPort = Event "Срабатывание аппаратной блокировки порта" Nothing UsbPowerOff
        [ Branch "Каналы данных и питание отключены" 0.40 (Just Isolation)
            (usbSuccess "Отключение питания порта и линий данных" [])
        , Branch "Каналы данных отключены, питание осталось" 0.60 Nothing poweredPort
        ]
    poweredPort = Event "Отключение каналов данных при сохранённом питании" Nothing UsbOvervoltage
        [ Branch "Отклонение напряжения зафиксировано" 0.30 Nothing overvoltage
        , Branch "Электрическое воздействие отсутствует" 0.70 Nothing
            (usbSuccess "Линии данных отключены, питаемый порт не повреждён" [])
        ]
    overvoltage = Event "Перенапряжение на цепи питания порта" (Just compromisedState) UsbPowerProtection
        [ Branch "Защита локализовала отказ в порте" 0.80 (Just LimitConsequences)
            (usbSuccess "Безопасное отключение питания порта"
                [Consequence "Порт недоступен, оборудование сохранено" Local Minor])
        , Branch "Защита не ограничила воздействие" 0.20 Nothing damagedPort
        ]
    damagedPort = Event "Отключение питания порта с физическим повреждением" (Just compromisedState) UsbBoardSurvives
        [ Branch "Материнская плата сохраняет функции" 0.45 (Just Isolation)
            (usbSuccess "Работа НСУ на остальных интерфейсах"
                [Consequence "Порт физически повреждён" Local Major])
        , Branch "Материнская плата отключена" 0.55 Nothing stationLoss
        ]
    stationLoss = Event "Отключение материнской платы и отказ наземной станции управления"
        (Just lostControlState) Certain
        [Branch "НСУ утратила связь с аппаратом" 1 Nothing usbLinkLoss]
    usbSuccess name consequences = End (successfulOutcome name consequences)

    -- событие B: проверка обнаружения аппаратной закладки системой мониторинга НСУ
    monitoring =
        Event "Состояние НСУ по данным системы мониторинга" Nothing Detected
            [ Branch "Закладка обнаружена" 0.7 Nothing detectedPayload
            , Branch "Закладка не обнаружена" 0.3 Nothing rights
            ]

    -- развилка по типу воздействия обнаруженной закладки (программная компрометация ОС или выжигание платы)
    detectedPayload =
        Event "Регистрация программного или электрического воздействия" Nothing PayloadType -- параметр модели: 0.8 программная / 0.2 деструктивная
            [ Branch "Компрометация ОС (руткиты, бэкдоры, перехват данных)" 0.8 Nothing quarantine
            , Branch "Деструктивное воздействие (перенапряжение)" 0.2 Nothing
                overvoltage
            ]

    -- попытка парирования компрометации ОС переводом станции в карантин (SafeState)
    quarantine =
        Event
            "Состояние НСУ после попытки изоляции порта и карантина ОС"
            (Just compromisedState) Recovered
            [ Branch "Карантин подтвердил восстановление" 0.75 (Just SafeState) -- успешный перевод ОС в карантин (параметр модели 0.75)
                (End
                    (successfulOutcome
                        "Компрометация локализована переводом ОС в карантин"
                        [ Consequence
                            "Временная блокировка интерфейсов НСУ, кратковременная потеря отображения телеметрии и видео"
                            Local
                            Minor
                        , Consequence
                            "Кратковременная активация БПЛА сценария «Потеря связи» (зависание на месте)"
                            Systemic
                            Minor
                        ]))

            , Branch "НСУ не восстановлена" 0.25 Nothing
                (Event
                    "Состояние после аварийного отключения связи с НСУ"
                    (Just degradedMissionState) Contained
                    [ Branch "Подтверждена безопасная автопосадка" 0.60 (Just LimitConsequences)
                        (End
                            (failedOutcome
                                "Канал связи принудительно отключён, БПЛА совершил посадку по сценарию «Потеря связи»"
                                telemetryFailureState
                                [ Consequence
                                    "Компрометация ОС НСУ и блокировка внешних интерфейсов станции"
                                    Local
                                    Major
                                , Consequence
                                    "Вынужденное прекращение миссии и аварийная посадка БПЛА в безопасной зоне"
                                    Systemic
                                    Hazardous
                                ]
                                (Damage 2 3 4 2 3)))

                    , Branch "Безопасная автопосадка не подтверждена" 0.40 Nothing
                        (End
                            (failedOutcome
                                "Закладка развернула скрытый канал связи, компрометация распространилась"
                                lostControlState
                                [ Consequence
                                    "Компрометация ОС НСУ (внедрение руткитов и бэкдоров)"
                                    Local
                                    Major
                                , Consequence
                                    "Потеря борта и телеметрии («ослепление» БПЛА: прекращение трансляции видео и координат GNSS)"
                                    Systemic
                                    Hazardous
                                , Consequence
                                    "Перехват управления БПЛА с подменой полётного задания / глушение и спуфинг сигналов связи"
                                    Systemic
                                    Catastrophic
                                ]
                                (Damage 4 4 5 4 5)))
                    ])
            ]

    -- событие C (когда мониторинг не обнаружил закладку): проверка ограничения прав пользователя в ОС
    rights =
        Event "Оценка ограничений исполнения кода в ОС" Nothing LeastPrivilege
            [ Branch "Запуск кода заблокирован правами ОС" 0.2 Nothing
                (End
                    (failedOutcome
                        "Чтение и копирование файлов (запуск кода заблокирован правами)"
                        compromisedState
                        [ Consequence
                            "Несанкционированное чтение и копирование файлов ФС НСУ"
                            Local
                            Major
                        , Consequence
                            "Утечка критической информации (копирование ключей СКЗИ и полётных логов)"
                            Systemic
                            Hazardous
                        ]
                        (Damage 1 2 1 2 4)))

            , Branch "Исполнение кода на НСУ" 0.8 Nothing
                (Event "Исполнение кода и компрометация наземной станции" (Just compromisedState) UsbImpact
                    [ impact 0.30 "Срыв управления" "Перехват управления и потеря штатных команд"
                        "БПЛА — управляемый полёт не обеспечен, задание прекращено" lostControlState
                        (Damage 3 4 5 3 5) Catastrophic
                    , impact 0.25 "Раскрытие данных" "Утечка защищённых полётных данных НСУ"
                        "БПЛА — продолжает полёт при нарушенной конфиденциальности полётных данных" compromisedState
                        (Damage 2 3 2 3 5) Hazardous
                    , impact 0.25 "Скрытая компрометация" "Данные оператора и состояние ПО НСУ недостоверны"
                        "БПЛА — задание прекращено из-за недостоверного наземного наблюдения" telemetryFailureState
                        (Damage 3 3 4 3 4) Hazardous
                    , impact 0.20 "Компрометация функций борта" "Бортовые функции управления или навигации нарушены"
                        "БПЛА — вышел за пределы допустимой траектории, задание прекращено" navigationFailureState
                        (Damage 4 4 5 4 4) Catastrophic
                    ])
            ]
    impact p name condition terminal state damage severity =
        Branch name p Nothing (End (failedOutcome terminal state
            [Consequence condition Local Major, Consequence terminal Systemic severity] damage))

-- Распределения описывают стендовые конфигурации, а наблюдаемый режим
-- выбирает соответствующую ветвь во время контрольного испытания.
usbLinkLoss :: EventTree
usbLinkLoss = Event "Потеря связи НСУ с БПЛА" (Just lostControlState) AirframeMode
    [ Branch "Неавтономный БПЛА" 0.50 Nothing
        (Event "Аварийный режим неавтономного БПЛА" (Just lostControlState) NonAutonomousResponse
            [ response 0.30 "Возврат" "БПЛА — вернулся в точку взлёта, задание прекращено" Major
            , response 0.25 "Зависание и посадка" "БПЛА — завис и выполнил плавную посадку" Major
            , response 0.20 "Экстренная посадка" "БПЛА — экстренно приземлился, задание прекращено" Hazardous
            , response 0.15 "Полёт по инерции" "БПЛА — устойчивый управляемый полёт не обеспечен" Hazardous
            , response 0.10 "Аппарат потерян" "БПЛА — аппарат потерян, задание прекращено" Catastrophic
            ])
    , Branch "Автономный БПЛА" 0.50 Nothing
        (Event "Режим автономного полёта без связи с НСУ" (Just lostControlState) AutonomousResponse
            [ response 0.25 "Возврат" "БПЛА — автономно вернулся в точку взлёта" Major
            , response 0.15 "Зависание и посадка" "БПЛА — завис и выполнил плавную посадку" Major
            , response 0.15 "Экстренная посадка" "БПЛА — экстренно приземлился, задание прекращено" Hazardous
            , response 0.35 "Продолжение задания" "БПЛА — выполнил задание автономно при утрате связи с НСУ" Minor
            , response 0.10 "Аппарат потерян" "БПЛА — аппарат потерян, задание прекращено" Catastrophic
            ])
    ]
  where
    response probability title terminal severity =
        Branch title probability action (End (failedOutcome terminal state consequences damage))
      where
        (action, state, damage) = case severity of
            Minor -> (Just LimitConsequences, SystemState True True False True False, Damage 2 1 2 1 1)
            Major -> (Just LimitConsequences, SystemState False True False True False, Damage 3 2 3 2 1)
            Hazardous -> (Nothing, lostControlState, Damage 4 3 5 3 2)
            Catastrophic -> (Nothing, lostControlState, Damage 5 4 5 4 2)
        consequences =
            [ Consequence "Материнская плата и функции НСУ недоступны" Local Hazardous
            , Consequence terminal Systemic severity
            ]

-- 2-22. Остальные сценарии главы 2 «Оценка уязвимостей»
-- Вероятности A, B, C, ранги и исходные компоненты ущерба взяты из главы 2.
-- Вероятности парирования и ограничения последствий заданы в модели.

-- Атака №2: работа направленного средства РЭБ (джаммера) по радиомодулю НСУ
electromagneticInterferenceAttack :: Attack
electromagneticInterferenceAttack =
    legacyAttack
        "Работа направленного средства РЭБ (джаммера) в радиусе действия БАС"
        Medium
        (Failover, 0.50, "Переключение управления на резервный защищённый радиоканал")
        (0.65, "Автономный возврат БПЛА в точку старта (RTH) по инерциальной системе при потере связи", degradedMissionState)
        (telemetryFailureState, lostControlState)
        (0.3, "Система может отсечь помеху")
        (0.6, "Сработал алгоритм перестройки на свободные частоты (ППРЧ)")
        (0.2, "Сохраняется стабильность протокола при высоком уровне потерь пакетов")
        ( "Помеха отфильтрована на аппаратном уровне, связь стабильна"
        , "Фильтрация не помогла, но ППРЧ успешно перевёл связь в чистый диапазон"
        , "ППРЧ не помог, связь нестабильна, телеметрия прерывается, частичная потеря управления"
        , "Полное подавление канала, разрыв связи, отказ системы управления"
        )
        (Damage 1 1 5 1 1)
        (Damage 5 4 5 4 1)

-- Атака №3: инъекция ложных команд управления через незащищенный USB-протокол манипулятора (HID)
usbCommandInjectionAttack :: Attack
usbCommandInjectionAttack =
    legacyAttack
        "Инъекция ложных команд через незащищённый USB-протокол манипулятора"
        High
        (Isolation, 0.55, "Принудительная изоляция скомпрометированного USB-интерфейса и перехват управления с резервного пульта")
        (0.60, "Перевод БПЛА в режим безопасного зависания (fail-safe loiter) и блокировка аварийных манёвров", degradedMissionState)
        (degradedMissionState, lostControlState)
        (0.2, "Сработала аппаратная блокировка неавторизованных USB-устройств")
        (0.4, "ОС распознала устройство по белому списку VID/PID")
        (0.5, "ПО управления отфильтровало аномальные команды")
        ( "Устройство заблокировано физически, атака не удалась"
        , "HID-устройство распознано как подозрительное и отключено"
        , "Инъекция команд произошла, но аномальные сигналы отфильтрованы; управление временно нарушено"
        , "Полная имитация команд оператора, перехват управления БПЛА"
        )
        (Damage 1 2 5 1 1)
        (Damage 5 4 5 4 1)

-- Атака №4: атака Tempest (дистанционный перехват изображения с монитора НСУ по ПЭМИН)
tempestAttack :: Attack
tempestAttack =
    legacyAttack
        "Tempest: дистанционный перехват изображения по побочным электромагнитным излучениям"
        Medium
        (Reconfiguration, 0.50, "Переключение вывода видеопотока на защищённый индикатор с подавлением ПЭМИН")
        (0.70, "Немедленное прекращение трансляции секретных данных и смена позиции НСУ", degradedMissionState)
        (compromisedState, degradedMissionState)
        (0.6, "Соблюдено физическое зонирование НСУ")
        (0.4, "Используются экранированные кабели видеосигнала")
        (0.3, "Применено программное зашумление изображения")
        ( "Атакующий не может разместить оборудование достаточно близко, атака не удалась"
        , "Излучение кабелей подавлено, перехват возможен только с матрицы монитора"
        , "Восстановлены лишь фрагменты данных; частичная утечка информации"
        , "Полный дистанционный перехват видеопотока в реальном времени"
        )
        (Damage 1 3 5 4 4)
        (Damage 1 3 5 4 4)

-- Атака №5: внезапный скачок или просадка напряжения в первичной сети питания НСУ
powerFailureAttack :: Attack
powerFailureAttack =
    legacyAttack
        "Внезапный скачок или просадка напряжения в первичной сети питания"
        Medium
        (Failover, 0.60, "Горячий перезапуск НСУ от аварийного генератора с восстановлением сессии связи")
        (0.75, "Автоматический переход БПЛА в режим возврата на точку старта (fail-safe RTH) при отключении НСУ", returningOnboard)
        (stationDown, lostControlState)
        (0.4, "Контроллер питания стабилизировал напряжение")
        (0.8, "НСУ перешла на резервный источник питания (ИБП/АКБ)")
        (0.5, "ПО корректно завершило работу и сохранило полётные данные")
        ( "Система стабилизации сгладила скачок, НСУ работает штатно"
        , "Стабилизатор не справился, но система перешла на резервное питание"
        , "НСУ аварийно остановлена. Полётные логи сохранены, управление с НСУ потеряно"
        , "НСУ обесточена. Полётные данные потеряны, управление с НСУ недоступно"
        )
        (Damage 5 2 5 4 1)
        (Damage 5 2 5 4 4)
  where
    -- При остановке НСУ борт может выполнить автовозврат. Канал НСУ остаётся недоступным.
    stationDown = degradedMissionState {controlAvailable = False, telemetryAvailable = False}
    returningOnboard = stationDown {controlAvailable = True}

-- Атака №6: атака повтора (Replay) на протоколы передачи данных НСУ
replayGcsAttack :: Attack
replayGcsAttack =
    legacyAttack
        "Replay (НСУ): перехват легитимного пакета команды и его повторная трансляция"
        High
        (Reconfiguration, 0.55, "Принудительная перегенерация сессионных ключей и сброс очереди команд")
        (0.60, "Переход бортового контроллера в автономный режим выполнения полётного задания (fail-safe)", degradedMissionState)
        (degradedMissionState, lostControlState)
        (0.4, "Проверена привязка к идентификатору текущей сессии и метке времени")
        (0.6, "Проверена последовательность номеров пакетов (anti-replay журнал)")
        (0.8, "Проверена целостность пакета CRC")
        ( "Идентификатор сессии не совпадает, пакет отклонён"
        , "Порядковый номер пакета уже использован или устарел, атака прервана"
        , "Повторный пакет принят как валидный; произошло несанкционированное выполнение команды"
        , "Пакет принят без проверок; полная компрометация канала управления"
        )
        (Damage 5 5 5 4 3)
        (Damage 5 5 5 4 3)

-- Атака №7: атака «человек посередине» (MITM) при загрузке карт на НСУ по HTTP
mapMitmAttack :: Attack
mapMitmAttack =
    legacyAttack
        "MITM при обновлении карт через незашифрованный HTTP"
        High
        (Reconfiguration, 0.60, "Переключение навигационного интерфейса на резервную локальную БД рельефа и телеметрию высотомера")
        (0.65, "Автоматическое ограничение минимальной безопасной высоты полёта по радиовысотомеру и лидару", degradedMissionState)
        (degradedMissionState, navigationFailureState)
        (0.5, "Используются предварительно проверенные офлайн-карты")
        (0.3, "Картографический модуль проверил целостность данных")
        (0.4, "Оператор обнаружил несоответствие визуальной подложки")
        ( "Система работает с проверенными офлайн-данными"
        , "Подменённые данные отвергнуты из-за неверной контрольной суммы"
        , "Ложные карты загружены, но оператор заметил аномалию и прекратил полёт"
        , "Подмена прошла успешно, оператор дезориентирован; траектория изменена"
        )
        (Damage 1 1 5 1 1)
        (Damage 5 3 5 4 1)

-- Атака №8: внедрение вредоносного ПО в ОС НСУ через уязвимость нулевого дня (0-day)
zeroDayAttack :: Attack
zeroDayAttack =
    legacyAttack
        "Внедрение вредоносного ПО через уязвимость нулевого дня"
        Medium
        (Isolation, 0.50, "Изоляция скомпрометированного процесса в песочнице и откат к чистому снимку ОС")
        (0.60, "Аварийное отключение сетевых интерфейсов НСУ и передача управления БПЛА резервному посту", degradedMissionState)
        (compromisedState, lostControlState)
        (0.3, "Проактивная защита заблокировала аномальную активность")
        (0.5, "ОС работает в режиме минимальных привилегий")
        (0.4, "Система контроля целостности обнаружила изменения")
        ( "Проактивная защита заблокировала эксплуатацию уязвимости"
        , "Вредоносный код не смог закрепиться из-за отсутствия прав администратора"
        , "ВПО внедрилось, но контроль целостности обнаружил скрытое присутствие"
        , "Защита не сработала; скрытое закрепление ВПО и полная компрометация НСУ"
        )
        (Damage 3 1 2 1 3)
        (Damage 4 2 5 4 5)

-- Атака №9: модификация логики управления внедрением кода в исполняемые модули ПО GCS
gcsCodeInjectionAttack :: Attack
gcsCodeInjectionAttack =
    legacyAttack
        "Модификация логики управления внедрением кода в исполняемые модули GCS"
        High
        (Failover, 0.55, "Переключение на резервный экземпляр ПО НСУ с проверенным образом")
        (0.65, "Блокировка приёма команд от скомпрометированной НСУ бортовым контроллером и автовозврат БПЛА", degradedMissionState)
        (degradedMissionState, lostControlState)
        (0.5, "Контроль доступа заблокировал изменение файлов")
        (0.4, "Антивирус обнаружил изменение контрольных сумм")
        (0.3, "Оператор заметил нештатное поведение ПО")
        ( "Попытка модификации заблокирована ОС"
        , "Изменённый файл обнаружен и изолирован антивирусом"
        , "Код внедрён, но оператор заметил сбои и прервал миссию"
        , "Защита не сработала; модификация логики управления прошла успешно"
        )
        (Damage 4 2 4 4 2)
        (Damage 4 4 5 4 2)

-- Атака №10: атака повтора (Replay) в радиоканале управления БПЛА
replayChannelAttack :: Attack
replayChannelAttack =
    legacyAttack
        "Replay канала управления: повторная трансляция ранее перехваченной команды"
        High
        (SafeState, 0.60, "Отклонение конфликтующей команды супервизором и переход в режим удержания точки")
        (0.65, "Активация геозоны безопасности (geofencing) и принудительная посадка в назначенной зоне", degradedMissionState)
        (degradedMissionState, lostControlState)
        (0.6, "MAVLink v2 проверил последовательность пакетов и nonce")
        (0.4, "Сессионный ключ и временное окно ограничили время жизни команды")
        (0.5, "Полетный контроллер выполнил логическую проверку состояния")
        ( "Номер пакета уже использован; команда отклонена"
        , "Команда относится к устаревшей сессии; атака прервана"
        , "Команда принята, но её выполнение заблокировано логическим фильтром"
        , "Защита не сработала; выполнена несанкционированная команда"
        )
        (Damage 1 2 4 1 2)
        (Damage 4 3 5 4 2)

-- Атака №11: прослушивание радиоэфира для декодирования открытого протокола канала телеметрии
telemetryEavesdroppingAttack :: Attack
telemetryEavesdroppingAttack =
    legacyAttack
        "Прослушивание радиоэфира с целью декодирования открытого протокола телеметрии"
        Low
        (Reconfiguration, 0.55, "Динамическое включение пакетного шифрования и смена частотного плана")
        (0.70, "Переход в режим сокращённой телеметрии без передачи координат базы", degradedMissionState)
        (compromisedState, degradedMissionState)
        (0.3, "Используется узконаправленная антенна")
        (0.4, "Используется закрытый протокол кодирования")
        (0.6, "Сигнал маскируется широкополосной модуляцией")
        ( "Сигнал не перехвачен из-за направленности передачи"
        , "Сигнал перехвачен, но протокол не распознан"
        , "Данные получены частично из-за помех или модуляции"
        , "Полная дешифровка потока телеметрии в реальном времени"
        )
        (Damage 1 1 5 4 4)
        (Damage 1 1 5 4 5)

-- Атака №12: подмена телеметрической информации (внедрение ложных пакетов состояния БПЛА)
telemetrySpoofingAttack :: Attack
telemetrySpoofingAttack =
    legacyAttack
        "Внедрение в радиоэфир пакетов, имитирующих состояние БПЛА"
        Medium
        (Failover, 0.60, "Переключение отображения на резервный аутентифицированный канал телеметрии")
        (0.65, "Перевод БПЛА в режим автономного возврата без участия дезинформированного оператора", degradedMissionState)
        (telemetryFailureState, lostControlState)
        (0.5, "Радиомодем проверил аппаратную CRC")
        (0.3, "ПО НСУ проверило правдоподобность данных")
        (0.2, "Дублирующий канал позволил сверить данные")
        ( "Пакет с подменёнными данными отброшен радиомодемом"
        , "ПО управления зафиксировало аномальный скачок параметров"
        , "Ложные данные отображены, но оператор распознал атаку по дублирующему каналу"
        , "Подмена прошла успешно; оператор уверен в ложном состоянии БПЛА"
        )
        (Damage 1 1 5 1 2)
        (Damage 4 3 5 4 2)

-- Атака №13: несанкционированный перехват и просмотр видеотрансляции с БПЛА
videoEavesdroppingAttack :: Attack
videoEavesdroppingAttack =
    legacyAttack
        "Несанкционированный просмотр видеотрансляции с БПЛА"
        Low
        (Reconfiguration, 0.55, "Переключение видеопередатчика на закрытый скремблированный канал")
        (0.70, "Отключение радиовещания видео с переходом на локальную запись на бортовой носитель", degradedMissionState)
        (compromisedState, degradedMissionState)
        (0.3, "Направленная антенна ограничила зону распространения сигнала")
        (0.5, "Закрытый кодек или модуляция не позволили восстановить изображение")
        (0.4, "Динамическая смена частот нарушила устойчивый приём")
        ( "Злоумышленник находится вне луча передачи, перехват невозможен"
        , "Сигнал обнаружен, но изображение не восстановлено"
        , "Видеопоток перехвачен частично; изображение постоянно прерывается"
        , "Полная дешифровка и стабильный просмотр видеопотока"
        )
        (Damage 1 3 5 4 4)
        (Damage 1 3 5 4 4)

-- Атака №14: постановка помехи (глушение) на частоте канала видеотрансляции
videoJammingAttack :: Attack
videoJammingAttack =
    legacyAttack
        "Постановка помехи на частоте видеопотока для срыва целевой задачи"
        Medium
        (GracefulDegradation, 0.60, "Переход в режим контролируемой деградации: полёт по приборам и низкоскоростной телеметрии")
        (0.75, "Автоматический выход БПЛА из зоны помех по предзаданному маршруту возврата", degradedMissionState)
        (telemetryFailureState, degradedMissionState)
        (0.4, "Широкополосная модуляция сохранила видеотрансляцию")
        (0.3, "Запас мощности передатчика позволил преодолеть помеху")
        (0.7, "Видео автоматически записано на SD-карту")
        ( "Помеха неэффективна, видеотрансляция стабильна"
        , "Визуальный контроль сохранён за счёт мощности передатчика"
        , "Трансляция заблокирована, но данные сохранены на борту"
        , "Связь прервана, данные на борту не сохранены"
        )
        (Damage 1 1 5 1 1)
        (Damage 4 1 5 3 1)

-- Атака №15: спуфинг канала спутниковой навигации (трансляция ложного GPS/ГЛОНАСС-сигнала)
gnssSpoofingChannelAttack :: Attack
gnssSpoofingChannelAttack =
    legacyAttack
        "Трансляция ложного GPS/ГЛОНАСС-сигнала повышенной мощности"
        High
        (Reconfiguration, 0.60, "Отключение спутникового канала и реконфигурация навигации на инерциально-оптическую (IMU + одометрия)")
        (0.65, "Аварийная посадка БПЛА в безопасную зону с использованием парашютной/оптической системы (fail-safe)", degradedMissionState)
        (degradedMissionState, navigationFailureState)
        (0.3, "Многочастотный приёмник отфильтровал имитационную помеху")
        (0.6, "Система мониторинга сравнила GNSS с IMU и обнаружила атаку")
        (0.5, "Включён автономный режим по камере или экстренная посадка")
        ( "Помеха отсечена приёмником, навигация стабильна"
        , "Спуфинг обнаружен; БПЛА перешёл в безопасный режим"
        , "БПЛА начал уходить с курса, но автономная посадка сохранила аппарат"
        , "Защита не сработала; БПЛА уведён по ложным координатам"
        )
        (Damage 1 1 5 4 1)
        (Damage 5 5 5 4 1)

-- Атака №16: внедрение вредоносного ПО в прошивку полетного контроллера БПЛА
firmwareMalwareAttack :: Attack
firmwareMalwareAttack =
    legacyAttack
        "Внедрение вредоносного ПО в прошивку БПЛА"
        High
        (Failover, 0.55, "Переключение управления на резервный микроконтроллер с базовой сертифицированной прошивкой")
        (0.60, "Принудительное отключение основного ПК сторожевым таймером и выпуск аварийного парашюта", degradedMissionState)
        (degradedMissionState, lostControlState)
        (0.3, "Secure Boot заблокировал подменённую прошивку")
        (0.6, "Супервизор проверил SHA-256 прошивки и запустил восстановление")
        (0.4, "Система мониторинга обнаружила аномальную активность процессора")
        ( "Secure Boot обнаружил подмену, загрузка заблокирована"
        , "Супервизор выявил неверный хеш и включил восстановление"
        , "Вредоносный код запустился, система мониторинга обнаружила активность"
        , "Полная компрометация полётного контроллера и скрытая модификация задания"
        )
        (Damage 4 2 5 4 3)
        (Damage 4 4 5 4 3)

-- 17. Индивидуальное дерево для физического захвата БПЛА:
-- сам захват означает потерю аппарата и срыв миссии (все 4 исхода — отказы),
-- а HSM, Zeroize и самоликвидация ключей работают как барьеры
-- ограничения информационных последствий (LimitConsequences)

-- Атака №17: физический захват БПЛА с попыткой извлечения криптографических ключей
physicalCaptureAttack :: Attack
physicalCaptureAttack =
    Attack
        "Физический захват БПЛА"
        High
        securityFailure
        physicalCaptureTree

-- дерево событий для сценария физического захвата БПЛА
physicalCaptureTree :: EventTree
physicalCaptureTree =
    Event
        "Состояние защиты ключей аппаратным модулем HSM"
        (Just lostControlState) KeyModule
        [ Branch "Ключи защищены модулем HSM" 0.2 (Just LimitConsequences)
            (End
                (failedOutcome
                    "Аппарат потерян, но ключи в HSM защищены (информационные последствия ограничены)"
                    lostControlState
                    [ Consequence
                        "Физическая потеря захваченного БПЛА, ключи в HSM недоступны"
                        Local
                        Major
                    , Consequence
                        "Миссия сорвана, но компрометация ключей и сети БАС предотвращена"
                        Systemic
                        Major
                    ]
                    (Damage 5 1 5 1 1))) -- ущерб только за потерю борта и миссии без утечки ключей (U = 2.6)

        , Branch "Защита ключей модулем HSM не подтверждена" 0.8 Nothing
            (Event
                "Состояние ключей после вскрытия корпуса"
                (Just lostControlState) KeyErasure
                [ Branch "Экстренное стирание ключей подтверждено" 0.5 (Just LimitConsequences)
                    (End
                        (failedOutcome
                            "Аппарат потерян, ключи стёрты при вскрытии корпуса (последствия ограничены)"
                            lostControlState
                            [ Consequence
                                "Физическая потеря БПЛА и вскрытие корпуса, ключи стёрты Zeroize"
                                Local
                                Major
                            , Consequence
                                "Миссия сорвана, но утечка криптографических ключей предотвращена"
                                Systemic
                                Hazardous
                            ]
                            (Damage 5 2 5 2 1))) -- ущерб при стирании ключей при вскрытии (U = 3.0)

                , Branch "Экстренное стирание ключей не подтверждено" 0.5 Nothing
                    (Event
                        "Состояние ключей после длительной потери связи"
                        (Just lostControlState) KeyTimeout
                        [ Branch "Удаление ключей по таймеру подтверждено" 0.4 (Just LimitConsequences)
                            (End
                                (failedOutcome
                                    "Аппарат потерян, ключи удалены программно, но часть логов осталась доступна"
                                    lostControlState
                                    [ Consequence
                                        "Ключи стёрты по таймеру потери связи, но часть полётных логов доступна"
                                        Local
                                        Major
                                    , Consequence
                                        "Потеря БПЛА и частичная компрометация полётных данных"
                                        Systemic
                                        Hazardous
                                    ]
                                    (Damage 5 2 5 4 3)))

                        , Branch "Удаление ключей по таймеру не подтверждено" 0.6 Nothing
                            (End
                                (failedOutcome
                                    "Аппарат потерян, полная компрометация ключей и риск расшифровки всей сети БАС"
                                    lostControlState
                                    [ Consequence
                                        "Полное извлечение ключей шифрования и прошивки из памяти БПЛА"
                                        Local
                                        Hazardous
                                    , Consequence
                                        "Потеря БПЛА и компрометация ключей создают риск расшифровки сети связи БАС"
                                        Systemic
                                        Catastrophic
                                    ]
                                    (Damage 5 2 5 4 5))) -- По баллам методички U = 4,2. В строке итога напечатано 4,0.
                        ])
                ])
        ]

-- Атака №18: спуфинг GNSS с внесением ложных корректировок бортовым компьютером БПЛА
gnssSpoofingOnboardAttack :: Attack
gnssSpoofingOnboardAttack =
    legacyAttack
        "Спуфинг GNSS с внесением ложных корректировок бортовым компьютером"
        High
        (Reconfiguration, 0.60, "Исключение GNSS из контура фильтра Калмана и переход на навигацию по IMU и барометру")
        (0.65, "Переход в режим безопасного снижения и посадки по оптическим датчикам и дальномерам", degradedMissionState)
        (navigationFailureState, lostControlState)
        (0.4, "RAIM обнаружил аномалию навигационного сигнала")
        (0.6, "GNSS сверена с IMU (переход на удержание позиции)")
        (0.3, "Оптическая навигация позволила продолжить полёт")
        ( "Некорректный сигнал обнаружен и отброшен"
        , "Полетный контроллер выявил расхождение с IMU и удержал позицию"
        , "Дрон начал отклонение, но оптическая система скорректировала маршрут"
        , "Защита не сработала; БПЛА уведён по ложным навигационным данным"
        )
        (Damage 1 1 3 4 1)
        (Damage 5 4 5 4 1)

-- Атака №19: физическое подключение к внутренним шинам UART/CAN/I2C и отправка ложных данных датчиков
internalBusInjectionAttack :: Attack
internalBusInjectionAttack =
    legacyAttack
        "Физическое подключение к UART/CAN/I2C и отправка ложных данных от лица датчиков"
        High
        (Isolation, 0.55, "Аппаратное отключение скомпрометированной ветви шины (fail-silent) и опрос резервных датчиков")
        (0.65, "Переход полётного контроллера в аварийный режим стабилизации с немедленной посадкой", degradedMissionState)
        (degradedMissionState, lostControlState)
        (0.7, "Физическая защита плат заблокировала доступ к шине")
        (0.4, "Полетный контроллер обнаружил аномальный трафик и изолировал порт")
        (0.5, "Логическое разделение изолировало критические шины")
        ( "Физический доступ к шине заблокирован"
        , "Аномальная активность обнаружена, порт заблокирован"
        , "Нарушитель подменил сигналы периферии, но не получил доступ к управлению исполнительными механизмами"
        , "Полная имитация сигналов датчиков и непредсказуемое поведение БПЛА"
        )
        (Damage 1 2 4 2 1)
        (Damage 4 4 5 4 1)

-- Атака №20: радиотехническая разведка (пассивный перехват излучения для пеленгации БПЛА и НСУ)
radioDirectionFindingAttack :: Attack
radioDirectionFindingAttack =
    legacyAttack
        "Пассивный перехват излучения для определения координат БПЛА и НСУ"
        Low
        (GracefulDegradation, 0.60, "Переход БПЛА на полное радиомолчание с автономным продолжением миссии")
        (0.70, "Экстренная смена позиции мобильной НСУ и увод БПЛА по ложному маршруту", degradedMissionState)
        (compromisedState, degradedMissionState)
        (0.4, "Используется режим радиомолчания")
        (0.5, "Мощность сигнала адаптивно снижена")
        (0.3, "Направленная антенна ограничила зону обнаружения")
        ( "Миссия выполняется без излучения, БПЛА не обнаружен"
        , "Мощность сигнала снижена до фонового уровня"
        , "Триангуляция затруднена; местоположение раскрыто частично"
        , "БПЛА работает как радиомаяк; координаты аппарата и НСУ раскрыты"
        )
        (Damage 3 4 5 5 5)
        (Damage 3 4 5 5 5)

-- Для №21 и №22 сумма пяти баллов из главы 2 расходится с напечатанным итогом.
-- В расчёте используются баллы по отдельным категориям.
-- Атака №21: сниффинг телеметрии на стороне бортового передатчика для раскрытия заряда АКБ и координат
telemetrySniffingAttack :: Attack
telemetrySniffingAttack =
    legacyAttack
        "Сниффинг телеметрии для получения координат, заряда АКБ и статуса систем"
        Medium
        (Reconfiguration, 0.55, "Горячая ротация ключей шифрования телеметрии и переход на резервные частоты")
        (0.65, "Досрочный возврат БПЛА в безопасную зону для предотвращения перехвата по раскрытым координатам", degradedMissionState)
        (compromisedState, degradedMissionState)
        (0.6, "Телеметрические пакеты зашифрованы AES-256")
        (0.5, "ППРЧ затруднила захват целостного потока")
        (0.2, "Направленная антенна снизила уровень перехватываемого сигнала")
        ( "Данные зашифрованы; перехват не раскрывает информацию"
        , "Из-за ППРЧ не удалось собрать целостную последовательность пакетов"
        , "Поток декодирован частично; большая часть параметров потеряна"
        , "Полная дешифровка телеметрии и раскрытие критических параметров"
        )
        (Damage 1 2 3 3 5)
        (Damage 3 4 5 5 5)

-- Атака №22: подмена данных удаленной идентификации (Remote ID) для имитации ложных целей в воздухе
remoteIdSpoofingAttack :: Attack
remoteIdSpoofingAttack =
    legacyAttack
        "Подмена данных удалённой идентификации для имитации ложных целей"
        High
        (Reconfiguration, 0.55, "Перезапуск модуля Remote ID с переподписанием пакетов резервным ключом")
        (0.65, "Отключение скомпрометированного передатчика Remote ID и уведомление диспетчера по резервному каналу", degradedMissionState)
        (degradedMissionState, lostControlState)
        (0.4, "Цифровая подпись защитила данные идентификации")
        (0.5, "Данные сверены с реальными координатами GNSS")
        (0.2, "Источник запроса подтверждён внешней системой")
        ( "Подписанные данные не удалось подменить"
        , "Бортовая система обнаружила расхождение с реальной траекторией"
        , "Ложные данные переданы, но диспетчер обнаружил аномалию"
        , "Защита не сработала; ложная цель успешно имитирована"
        )
        (Damage 2 2 4 5 2)
        (Damage 5 5 5 5 2)

-- 23-27. Новые типы атак на рой ИБАС / FANET (из документа «Атаки доп»)
-- Строятся через конструктор securityTree:
-- 1-й барьер (предотвращение) -> обнаружение -> 2-й барьер (парирование отказа)
-- -> 3-й барьер (ограничение последствий с отдельной вероятностью pLimit)

-- функция построения дерева событий для сетевых/роевых атак на ИБАС (FANET)
securityTree
    :: String
    -> Double
    -> String
    -> Double
    -> Mitigation
    -> Double
    -> String
    -> Double
    -> (String, String)
    -> (String, String)
    -> Damage
    -> Damage
    -> EventTree
securityTree prevention pPrevent detection pDetect
             mitigation pMitigate
             limitAction pLimit
             (partialLocal, partialSystemic)
             (fullLocal, fullSystemic)
             partialDamage fullDamage =
    Event prevention Nothing Primary
        [ Branch "Сработала" pPrevent Nothing
            (End
                (successfulOutcome
                    "Атака предотвращена на первом барьере защиты"
                    [Consequence
                        "Штатная фильтрация и регистрация инцидента в журнале безопасности"
                        Local
                        Minor]))

        -- После неудачи первого барьера маршрут зависит от обнаружения атаки.
        , Branch "Не сработала" (1 - pPrevent) Nothing
            (Event detection Nothing Detected
                [ Branch "Обнаружена" pDetect Nothing response

                , Branch "Не обнаружена" (1 - pDetect) Nothing
                    (End
                        (failedOutcome
                            "Атака не обнаружена и реализована полностью (критический отказ)"
                            lostControlState
                            [ Consequence fullLocal Local Hazardous
                            , Consequence fullSystemic Systemic Catastrophic
                            ]
                            fullDamage))
                ])
        ]
  where
    -- узел 2-го барьера защиты: попытка парировать обнаруженный отказ
    response =
        Event
            ("Состояние после обнаружения нарушения и попытки парирования (" ++ mitigationLabel mitigation ++ ")")
            (Just compromisedState) Recovered
            [ Branch "Да" pMitigate (Just mitigation)
                (End
                    (successfulOutcome
                        "Отказ успешно парирован"
                        [Consequence
                            "Потребовалась перестройка режима работы / дополнительные защитные действия"
                            Local
                            Minor]))

            , Branch "Нет" (1 - pMitigate) Nothing
                limitation
            ]

    -- узел 3-го барьера защиты: сценарий ограничения последствий, когда отказ не удалось ни предотвратить, ни парировать
    limitation =
        Event
            ("Состояние после попытки ограничить последствия. " ++ limitAction)
            (Just degradedMissionState) Contained
            [ Branch "Да" pLimit (Just LimitConsequences)
                (End
                    (failedOutcome
                        ("Отказ не парирован, но последствия ограничены: " ++ limitAction)
                        degradedMissionState
                        [ Consequence partialLocal Local Minor
                        , Consequence partialSystemic Systemic Major
                        ]
                        partialDamage))

            , Branch "Нет" (1 - pLimit) Nothing
                (End
                    (failedOutcome
                        "Не удалось ни парировать отказ, ни ограничить последствия"
                        lostControlState
                        [ Consequence fullLocal Local Hazardous
                        , Consequence fullSystemic Systemic Catastrophic
                        ]
                        fullDamage))
            ]

-- Атака №23: атака Sybil (создание множества ложных идентичностей дронов в сети роя FANET)
sybilAttack :: Attack
sybilAttack =
    Attack "Sybil: создание множества ложных идентичностей в рое ИБАС (FANET)" High securityFailure
        (securityTree
            "Взаимная аутентификация участников роя"
            0.65
            "Контроль соответствия идентификаторов подтверждённым участникам"
            0.70
            Isolation
            0.80
            "Перевод роя в безопасный режим с блокировкой голосования и автономным возвратом"
            0.70
            ( "Заполнение таблиц соседей ложными идентификаторами и искажение репутации узлов"
            , "Переход роя в безопасный режим с ограничением функций распределения задач"
            )
            ( "Компрометация таблиц маршрутизации, репутации и механизма голосования роя"
            , "Исключение честных ИБАС, захват консенсуса роя и срыв выполнения миссии"
            )
            (Damage 2 2 3 2 2)
            (Damage 3 4 5 4 3))

-- Атака №24: атака Black Hole (захват маршрута в FANET и полный сброс проходящих пакетов)
blackHoleAttack :: Attack
blackHoleAttack =
    Attack "Black Hole: захват маршрута и полный сброс пакетов в сети ИБАС" High securityFailure
        (securityTree
            "Проверка нескольких путей доставки команд"
            0.55
            "Контроль доставки пакетов по наблюдениям и подтверждениям приёма"
            0.75
            Reconfiguration
            0.85
            "Переход изолированных ИБАС на автономное выполнение полётного задания (fail-safe)"
            0.70
            ( "Потеря части пакетов на скомпрометированном ретрансляторе"
            , "Задержка доставки телеметрии и вынужденный переход сегмента роя в автономный режим"
            )
            ( "Полная блокировка пересылки пакетов через центральный узел маршрута"
            , "Срыв доставки команд управления и телеметрии, разделение и потеря связности роя"
            )
            (Damage 2 2 3 2 2)
            (Damage 4 4 5 4 2))

-- Атака №25: атака Gray Hole (скрытый выборочный сброс пакетов под видом нестабильности канала)
grayHoleAttack :: Attack
grayHoleAttack =
    Attack "Gray Hole: выборочный скрытый сброс пакетов в сети ИБАС" High securityFailure
        (securityTree
            "Оценка доверия к узлам пересылки"
            0.50
            "Контроль устойчивых потерь приоритетных пакетов"
            0.60
            Reconfiguration
            0.80
            "Дублирование критичных команд по резервному широковещательному каналу и снижение скорости роя"
            0.75
            ( "Периодическая потеря части пакетов телеметрии под видом нестабильности канала"
            , "Скрытая деградация связи и рост задержек при перестроении маршрутов"
            )
            ( "Систематическое отбрасывание критичных пакетов управления без обнаружения"
            , "Принятие роем ошибочных решений по неполным данным и срыв групповой миссии"
            )
            (Damage 2 2 3 2 2)
            (Damage 3 3 4 3 2))

-- Атака №26: атака Wormhole (создание скрытого туннеля между двумя точками и искажение топологии роя)
wormholeAttack :: Attack
wormholeAttack =
    Attack "Wormhole: туннелирование пакетов и искажение топологии роя ИБАС" High securityFailure
        (securityTree
            "Проверка физического соседства участников"
            0.60
            "Сверка подтверждённых и заявленных соседств"
            0.70
            Reconfiguration
            0.85
            "Фиксация безопасных дистанций эшелонирования по бортовым радарам/лидарам и возврат на базу"
            0.70
            ( "Искажение локальных таблиц соседства между удалёнными участками сети"
            , "Рост задержек и принудительное завершение миссии в режиме безопасного эшелонирования"
            )
            ( "Перехват основных маршрутов роя через скрытый туннель между двумя точками"
            , "Полное искажение топологии FANET, потеря контроля над частью роя и срыв миссии"
            )
            (Damage 2 2 3 2 2)
            (Damage 4 4 5 4 3))

-- Атака №27: атака DoS/DDoS (перегрузка каналов связи и вычислительных очередей ИБАС и НСУ)
dosAttack :: Attack
dosAttack =
    Attack "DoS/DDoS: перегрузка каналов связи и вычислительных ресурсов ИБАС" High securityFailure
        (securityTree
            "Фильтрация нагрузки и обслуживание приоритетных команд"
            0.65
            "Контроль нагрузки вычислителя"
            0.80
            Failover
            0.80
            "Переход ИБАС в режим полной локальной автономности и посадка в безопасной зоне"
            0.75
            ( "Переполнение очередей запросов и вытеснение некритичной телеметрии"
            , "Переход ИБАС в режим контролируемой деградации и локальной автономности"
            )
            ( "Исчерпание пропускной способности канала и вычислительных ресурсов узлов"
            , "Полная потеря доступности связи, задержка критичных команд и срыв миссии БАС"
            )
            (Damage 2 2 3 2 2)
            (Damage 4 3 5 4 2))

-- Порядок в списке совпадает с номерами в отчёте и каталогах со схемами.
allAttacks :: [Attack]
allAttacks = zipWith completeAttack [1..]
    [ usbAttack
    , electromagneticInterferenceAttack
    , usbCommandInjectionAttack
    , tempestAttack
    , powerFailureAttack
    , replayGcsAttack
    , mapMitmAttack
    , zeroDayAttack
    , gcsCodeInjectionAttack
    , replayChannelAttack
    , telemetryEavesdroppingAttack
    , telemetrySpoofingAttack
    , videoEavesdroppingAttack
    , videoJammingAttack
    , gnssSpoofingChannelAttack
    , firmwareMalwareAttack
    , physicalCaptureAttack
    , gnssSpoofingOnboardAttack
    , internalBusInjectionAttack
    , radioDirectionFindingAttack
    , telemetrySniffingAttack
    , remoteIdSpoofingAttack
    , sybilAttack
    , blackHoleAttack
    , grayHoleAttack
    , wormholeAttack
    , dosAttack
    ]

-- До конечного состояния БПЛА каждый компонентный этап сохраняется в маршруте.
-- Для оценок V используется функциональная безопасность всей БАС.
completeAttack :: Int -> Attack -> Attack
completeAttack number attack = attack {attackTree = root}
  where
    root = Event ("Инициирующее событие. " ++ attackName attack) Nothing Certain
        [Branch "Начало развития ситуации" 1 Nothing (complete Nothing (attackTree attack))]
    profile = flightFor number
    complete lastAction (Event name state gate branches) =
        Event label state gate (map step branches)
      where
        label = functionalLabel gate name ++ maybe "" (condition gate) profile
        step branch = branch {branchNext = complete action (branchNext branch)}
          where
            action = case branchMitigation branch of
                Nothing -> lastAction
                present -> present
    complete lastAction (End outcome) = case profile of
        Just spec -> finalAt spec lastAction outcome
        Nothing -> explicitTerminal outcome

    condition gate spec = case gate of
        Residual -> ". " ++ monitorCaption (initialMetric spec)
        Detected -> ". " ++ monitorCaption (initialMetric spec)
        Recovered -> ". Контроль после действия. " ++ monitorCaption (recoveryMetric spec) ++ extraChecks
        Contained -> ". Контроль безопасного режима. " ++ monitorCaption (containmentMetric spec) ++ extraChecks
        _ -> ""

    extraChecks
        | number == 27 = ". Учитываются уровень и скорость падения заряда АКБ"
        | number `elem` [12,15,18,19] = ". Проверяются координаты, высота, траектория и ориентация"
        | otherwise = ""

    explicitTerminal outcome =
        Event (outcomeName outcome) (Just (outcomeState outcome)) Certain
            [Branch "Фиксация конечного состояния БПЛА" 1 Nothing (End resolved)]
      where
        resolved = outcome {outcomeName = explicitLabel outcome}
    explicitLabel outcome
        | "БПЛА — " `isPrefixOf` name = name
        | number == 17 =
            "БПЛА — потерян, задание прекращено. " ++ captureDetails name
        | not (securityFailure (outcomeState outcome)) = "БПЛА — полётное задание выполняется"
        | missionAvailable (outcomeState outcome) =
            "БПЛА — полёт продолжается при нарушении конфиденциальности данных"
        | "Канал связи принудительно отключён" `isPrefixOf` name =
            "БПЛА — приземлился в безопасной зоне после отключения канала НСУ"
        | otherwise = "БПЛА — задание прекращено. " ++ name
      where
        name = outcomeName outcome
        captureDetails text = case maybe text id (stripPrefix "Аппарат потерян, " text) of
            'н' : 'о' : ' ' : first : rest -> toUpper first : rest
            first : rest -> toUpper first : rest
            [] -> ""

-- Граница функции компонента и результат полёта фиксируются раздельно.
-- В узле CheckFlight оценивается наблюдаемый результат после неудачи мер.
finalAt :: FlightSpec -> Maybe Mitigation -> Outcome -> EventTree
finalAt spec action outcome
    | not failed = single (outcomeName outcome) (outcome
        { outcomeName = "БПЛА — " ++ normalText
        , outcomeConsequences = locals ++ [Consequence normalText Systemic Minor]
        })
    | action == Just LimitConsequences =
        single "Защитное действие ограничило последствия" (resolved False (limitedEnd spec))
    | otherwise = case unresolved spec of
        Fixed ending -> single (flightCondition (unresolved spec)) (resolved False ending)
        Verified key tolerable critical ->
            Event (flightCondition (unresolved spec)) Nothing (CheckFlight key)
                [ Branch "Критический допуск устойчиво не превышен" 0.60 Nothing (End (resolved True tolerable))
                , Branch "Критический допуск устойчиво превышен" 0.40 Nothing (End (resolved False critical))
                ]
  where
    normalText = maybe "выполняет задание после срабатывания профилактической защиты"
        (const (restoredText spec)) action
    failed = securityFailure (outcomeState outcome)
    locals = filter ((== Local) . consequenceScope) (outcomeConsequences outcome)
    single name leaf =
        Event name Nothing Certain [Branch "Фиксация конечного состояния БПЛА" 1 Nothing (End leaf)]
    resolved lower ending = Outcome
        { outcomeName = "БПЛА — " ++ flightText ending
        , outcomeState = flightState ending
        , outcomeConsequences =
            Consequence (flightText ending) Systemic (flightSeverity ending) : locals
        , outcomeDamage = (if lower then reduceDamage else id) <$> outcomeDamage outcome
        }
functionalLabel :: Gate -> String -> String
functionalLabel gate name = case gate of
    Primary -> "Первый барьер. " ++ stripQuestion name
    Secondary -> "Дополнительная защита. " ++ stripQuestion name
    Residual -> "Оценка масштаба отклонений. " ++ stripQuestion name
    Detected -> "Контроль признаков отказа. " ++ stripQuestion name
    Recovered -> "Парирование. " ++ stripQuestion name
    Contained -> "Ограничение последствий. " ++ stripQuestion name
    _ -> stripQuestion name
  where
    stripQuestion text = case reverse text of
        '?' : rest -> reverse rest
        _ -> text
